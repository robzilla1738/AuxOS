#!/usr/bin/env python3
"""Successor compiler seed: a small freestanding integer language with a deterministic VM.

This is a bootstrap seed, not a self-hosting compiler for Rust or AuxOS. It compiles a
lexically scoped, integer-only language (functions, recursion, locals, assignment,
``if``/``else``, ``while``, arithmetic/comparison/logical expressions) to a canonical
bytecode container and executes that bytecode on a bounded stack VM. No host compiler,
linker, shared library, network service, or timestamp is involved; identical source
bytes produce byte-identical bytecode artifacts.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
from pathlib import Path
import struct
import sys
from typing import Any, Sequence

MAGIC = b"AUXSUCC\x00"
FORMAT_VERSION = 1
HEADER_SIZE = 56
MASK64 = (1 << 64) - 1
SIGN_BIT = 1 << 63
DEFAULT_MAX_STEPS = 1_000_000
MAX_STACK_VALUES = 1_000_000
MAX_CALL_DEPTH = 10_000

OP_CONST = 0x01
OP_ADD = 0x02
OP_SUB = 0x03
OP_MUL = 0x04
OP_DIV = 0x05
OP_MOD = 0x06
OP_NEG = 0x07
OP_EQ = 0x08
OP_NE = 0x09
OP_LT = 0x0A
OP_LE = 0x0B
OP_GT = 0x0C
OP_GE = 0x0D
OP_NOT = 0x0E
OP_JZ = 0x10
OP_JMP = 0x11
OP_LOAD = 0x12
OP_STORE = 0x13
OP_CALL = 0x14
OP_RET = 0x15

BINARY_OPS = {
    "+": OP_ADD,
    "-": OP_SUB,
    "*": OP_MUL,
    "/": OP_DIV,
    "%": OP_MOD,
    "==": OP_EQ,
    "!=": OP_NE,
    "<": OP_LT,
    "<=": OP_LE,
    ">": OP_GT,
    ">=": OP_GE,
}
KEYWORDS = frozenset({"fn", "let", "if", "else", "while", "return"})
SINGLE_OPS = frozenset("+-*/%<>=!(){}:;,")


class SuccessorError(Exception):
    """Base error for successor source, bytecode, and execution failures."""


class CompileError(SuccessorError):
    """Raised for lexing, parsing, or semantic compilation failures."""


class VmError(SuccessorError):
    """Raised for malformed bytecode or runtime VM failures."""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def wrap_i64(value: int) -> int:
    value &= MASK64
    return value - (1 << 64) if value >= SIGN_BIT else value


@dataclass(frozen=True)
class Token:
    kind: str
    value: str
    line: int
    column: int


def tokenize(source: str) -> list[Token]:
    tokens: list[Token] = []
    i = 0
    line = 1
    column = 1
    length = len(source)
    while i < length:
        ch = source[i]
        if ch in " \t\r":
            i += 1
            column += 1
            continue
        if ch == "\n":
            i += 1
            line += 1
            column = 1
            continue
        if ch == "/" and i + 1 < length and source[i + 1] == "/":
            while i < length and source[i] != "\n":
                i += 1
                column += 1
            continue
        if ("a" <= ch <= "z") or ("A" <= ch <= "Z") or ch == "_":
            start = i
            start_col = column
            while i < length and (
                ("a" <= source[i] <= "z")
                or ("A" <= source[i] <= "Z")
                or ("0" <= source[i] <= "9")
                or source[i] == "_"
            ):
                i += 1
                column += 1
            word = source[start:i]
            kind = "kw" if word in KEYWORDS else "ident"
            tokens.append(Token(kind, word, line, start_col))
            continue
        if "0" <= ch <= "9":
            start = i
            start_col = column
            while i < length and "0" <= source[i] <= "9":
                i += 1
                column += 1
            tokens.append(Token("int", source[start:i], line, start_col))
            continue
        two = source[i : i + 2]
        if two in ("==", "!=", "<=", ">=", "&&", "||", "->"):
            tokens.append(Token("op", two, line, column))
            i += 2
            column += 2
            continue
        if ch in SINGLE_OPS:
            tokens.append(Token("op", ch, line, column))
            i += 1
            column += 1
            continue
        raise CompileError(f"unexpected character {ch!r} at {line}:{column}")
    tokens.append(Token("eof", "", line, column))
    return tokens


@dataclass(frozen=True)
class IntExpr:
    value: int
    token: Token


@dataclass(frozen=True)
class VarExpr:
    name: str
    token: Token


@dataclass(frozen=True)
class UnaryExpr:
    op: str
    operand: "Expr"
    token: Token


@dataclass(frozen=True)
class BinaryExpr:
    op: str
    left: "Expr"
    right: "Expr"
    token: Token


@dataclass(frozen=True)
class CallExpr:
    name: str
    args: tuple["Expr", ...]
    token: Token


Expr = IntExpr | VarExpr | UnaryExpr | BinaryExpr | CallExpr


@dataclass(frozen=True)
class LetStmt:
    name: str
    value: Expr
    token: Token


@dataclass(frozen=True)
class AssignStmt:
    name: str
    value: Expr
    token: Token


@dataclass(frozen=True)
class IfStmt:
    condition: Expr
    then_body: tuple["Stmt", ...]
    else_body: tuple["Stmt", ...]
    token: Token


@dataclass(frozen=True)
class WhileStmt:
    condition: Expr
    body: tuple["Stmt", ...]
    token: Token


@dataclass(frozen=True)
class ReturnStmt:
    value: Expr
    token: Token


Stmt = LetStmt | AssignStmt | IfStmt | WhileStmt | ReturnStmt


@dataclass(frozen=True)
class FunctionDecl:
    name: str
    params: tuple[str, ...]
    body: tuple[Stmt, ...]
    token: Token


@dataclass(frozen=True)
class Program:
    functions: tuple[FunctionDecl, ...]


class Parser:
    def __init__(self, tokens: Sequence[Token]) -> None:
        self.tokens = list(tokens)
        self.pos = 0

    def peek(self, offset: int = 0) -> Token:
        index = self.pos + offset
        if index >= len(self.tokens):
            return self.tokens[-1]
        return self.tokens[index]

    def advance(self) -> Token:
        token = self.peek()
        if token.kind != "eof":
            self.pos += 1
        return token

    def error(self, message: str, token: Token | None = None) -> CompileError:
        at = self.peek() if token is None else token
        return CompileError(f"{message} at {at.line}:{at.column}")

    def expect_op(self, value: str) -> Token:
        token = self.peek()
        if token.kind != "op" or token.value != value:
            raise self.error(f"expected {value!r}")
        return self.advance()

    def expect_kw(self, value: str) -> Token:
        token = self.peek()
        if token.kind != "kw" or token.value != value:
            raise self.error(f"expected keyword {value!r}")
        return self.advance()

    def expect_ident(self) -> Token:
        token = self.peek()
        if token.kind != "ident":
            raise self.error("expected identifier")
        return self.advance()

    def parse_program(self) -> Program:
        functions: list[FunctionDecl] = []
        while self.peek().kind != "eof":
            functions.append(self.parse_function())
        if not functions:
            raise self.error("program must define at least one function")
        return Program(tuple(functions))

    def parse_function(self) -> FunctionDecl:
        fn_token = self.expect_kw("fn")
        name_token = self.expect_ident()
        self.expect_op("(")
        params: list[str] = []
        if not (self.peek().kind == "op" and self.peek().value == ")"):
            while True:
                param = self.expect_ident()
                self.expect_op(":")
                param_type = self.expect_ident()
                if param_type.value != "i64":
                    raise self.error("only i64 parameter types are supported", param_type)
                params.append(param.value)
                if self.peek().kind == "op" and self.peek().value == ",":
                    self.advance()
                    continue
                break
        self.expect_op(")")
        self.expect_op("->")
        return_type = self.expect_ident()
        if return_type.value != "i64":
            raise self.error("only i64 return types are supported", return_type)
        self.expect_op("{")
        body = self.parse_block()
        return FunctionDecl(name_token.value, tuple(params), tuple(body), fn_token)

    def parse_block(self) -> list[Stmt]:
        statements: list[Stmt] = []
        while not (self.peek().kind == "op" and self.peek().value == "}"):
            if self.peek().kind == "eof":
                raise self.error("unterminated block; expected '}'")
            statements.append(self.parse_statement())
        self.expect_op("}")
        return statements

    def parse_statement(self) -> Stmt:
        token = self.peek()
        if token.kind == "kw" and token.value == "let":
            self.advance()
            name = self.expect_ident()
            self.expect_op("=")
            value = self.parse_expr()
            self.expect_op(";")
            return LetStmt(name.value, value, name)
        if token.kind == "kw" and token.value == "if":
            self.advance()
            self.expect_op("(")
            condition = self.parse_expr()
            self.expect_op(")")
            self.expect_op("{")
            then_body = tuple(self.parse_block())
            else_body: list[Stmt] = []
            if self.peek().kind == "kw" and self.peek().value == "else":
                self.advance()
                self.expect_op("{")
                else_body = self.parse_block()
            return IfStmt(condition, then_body, tuple(else_body), token)
        if token.kind == "kw" and token.value == "while":
            self.advance()
            self.expect_op("(")
            condition = self.parse_expr()
            self.expect_op(")")
            self.expect_op("{")
            body = tuple(self.parse_block())
            return WhileStmt(condition, body, token)
        if token.kind == "kw" and token.value == "return":
            self.advance()
            value = self.parse_expr()
            self.expect_op(";")
            return ReturnStmt(value, token)
        if (
            token.kind == "ident"
            and self.peek(1).kind == "op"
            and self.peek(1).value == "="
        ):
            name = self.advance()
            self.advance()
            value = self.parse_expr()
            self.expect_op(";")
            return AssignStmt(name.value, value, name)
        raise self.error("expected statement", token)

    def parse_expr(self) -> Expr:
        return self.parse_or()

    def parse_or(self) -> Expr:
        expr = self.parse_and()
        while self.peek().kind == "op" and self.peek().value == "||":
            op = self.advance()
            expr = BinaryExpr("||", expr, self.parse_and(), op)
        return expr

    def parse_and(self) -> Expr:
        expr = self.parse_equality()
        while self.peek().kind == "op" and self.peek().value == "&&":
            op = self.advance()
            expr = BinaryExpr("&&", expr, self.parse_equality(), op)
        return expr

    def parse_equality(self) -> Expr:
        expr = self.parse_relational()
        while self.peek().kind == "op" and self.peek().value in ("==", "!="):
            op = self.advance()
            expr = BinaryExpr(op.value, expr, self.parse_relational(), op)
        return expr

    def parse_relational(self) -> Expr:
        expr = self.parse_additive()
        while self.peek().kind == "op" and self.peek().value in ("<", "<=", ">", ">="):
            op = self.advance()
            expr = BinaryExpr(op.value, expr, self.parse_additive(), op)
        return expr

    def parse_additive(self) -> Expr:
        expr = self.parse_multiplicative()
        while self.peek().kind == "op" and self.peek().value in ("+", "-"):
            op = self.advance()
            expr = BinaryExpr(op.value, expr, self.parse_multiplicative(), op)
        return expr

    def parse_multiplicative(self) -> Expr:
        expr = self.parse_unary()
        while self.peek().kind == "op" and self.peek().value in ("*", "/", "%"):
            op = self.advance()
            expr = BinaryExpr(op.value, expr, self.parse_unary(), op)
        return expr

    def _parse_int_literal(self, token: Token) -> int:
        significant = token.value.lstrip("0") or "0"
        if len(significant) > 19:
            raise self.error("integer literal out of i64 range", token)
        try:
            return int(significant)
        except ValueError as exc:
            raise self.error("integer literal out of i64 range", token) from exc

    def parse_unary(self) -> Expr:
        token = self.peek()
        if token.kind == "op" and token.value in ("-", "!"):
            self.advance()
            if token.value == "-" and self.peek().kind == "int":
                literal = self.peek()
                if self._parse_int_literal(literal) == SIGN_BIT:
                    self.advance()
                    return IntExpr(-SIGN_BIT, token)
            return UnaryExpr(token.value, self.parse_unary(), token)
        return self.parse_primary()

    def parse_primary(self) -> Expr:
        token = self.peek()
        if token.kind == "int":
            self.advance()
            value = self._parse_int_literal(token)
            if value > (1 << 63) - 1:
                raise self.error("integer literal out of i64 range", token)
            return IntExpr(value, token)
        if token.kind == "ident":
            self.advance()
            if self.peek().kind == "op" and self.peek().value == "(":
                self.advance()
                args: list[Expr] = []
                if not (self.peek().kind == "op" and self.peek().value == ")"):
                    while True:
                        args.append(self.parse_expr())
                        if self.peek().kind == "op" and self.peek().value == ",":
                            self.advance()
                            continue
                        break
                self.expect_op(")")
                return CallExpr(token.value, tuple(args), token)
            return VarExpr(token.value, token)
        if token.kind == "op" and token.value == "(":
            self.advance()
            expr = self.parse_expr()
            self.expect_op(")")
            return expr
        raise self.error("expected expression", token)


@dataclass(frozen=True)
class FunctionInfo:
    name: str
    arity: int
    local_count: int
    entry_pc: int


@dataclass(frozen=True)
class Bytecode:
    version: int
    source_sha256: bytes
    entry_index: int
    functions: tuple[FunctionInfo, ...]
    code: bytes


class Compiler:
    def __init__(self, program: Program, *, entry: str) -> None:
        self.program = program
        self.functions: dict[str, tuple[int, FunctionDecl]] = {}
        for index, fn in enumerate(program.functions):
            if fn.name in self.functions:
                raise self.error(f"duplicate function {fn.name!r}", fn.token)
            self.functions[fn.name] = (index, fn)
        if entry not in self.functions:
            raise CompileError(f"entry function {entry!r} not found")
        entry_index, entry_fn = self.functions[entry]
        if entry_fn.params:
            raise self.error(
                f"entry function {entry!r} must take zero parameters", entry_fn.token
            )
        self.entry_index = entry_index
        self.code = bytearray()
        self.function_meta: list[FunctionInfo] = []
        self.scopes: list[dict[str, int]] = []
        self.local_count = 0
        self.labels: dict[str, int] = {}
        self.fixups: list[tuple[int, str]] = []
        self.label_counter = 0

    def error(self, message: str, token: Token) -> CompileError:
        return CompileError(f"{message} at {token.line}:{token.column}")

    def emit(self, byte: int) -> None:
        self.code.append(byte)

    def emit_u16(self, value: int) -> None:
        if not 0 <= value <= 0xFFFF:
            raise CompileError(f"bytecode u16 overflow: {value}")
        self.code += struct.pack("<H", value)

    def emit_u32(self, value: int) -> None:
        if not 0 <= value <= 0xFFFFFFFF:
            raise CompileError(f"bytecode u32 overflow: {value}")
        self.code += struct.pack("<I", value)

    def emit_i64(self, value: int) -> None:
        self.code += struct.pack("<q", wrap_i64(value))

    def emit_const(self, value: int) -> None:
        self.emit(OP_CONST)
        self.emit_i64(value)

    def new_label(self, prefix: str) -> str:
        self.label_counter += 1
        return f"{prefix}_{self.label_counter}"

    def mark_label(self, label: str) -> None:
        self.labels[label] = len(self.code)

    def emit_jump(self, opcode: int, label: str) -> None:
        self.emit(opcode)
        position = len(self.code)
        self.emit_u32(0)
        self.fixups.append((position, label))

    def resolve_fixups(self) -> None:
        for position, label in self.fixups:
            if label not in self.labels:
                raise CompileError(f"unresolved jump label {label!r}")
            struct.pack_into("<I", self.code, position, self.labels[label])
        self.fixups.clear()
        self.labels.clear()

    def push_scope(self) -> None:
        self.scopes.append({})

    def pop_scope(self) -> None:
        self.scopes.pop()

    def declare(self, name: str, token: Token) -> int:
        if name in self.scopes[-1]:
            raise self.error(f"duplicate local variable {name!r}", token)
        slot = self.local_count
        self.local_count += 1
        if self.local_count > 0xFFFF:
            raise self.error("too many local slots in function", token)
        self.scopes[-1][name] = slot
        return slot

    def resolve(self, name: str, token: Token) -> int:
        for scope in reversed(self.scopes):
            if name in scope:
                return scope[name]
        raise self.error(f"unknown variable {name!r}", token)

    def compile_expr(self, expr: Expr) -> None:
        if isinstance(expr, IntExpr):
            self.emit_const(expr.value)
            return
        if isinstance(expr, VarExpr):
            self.emit(OP_LOAD)
            self.emit_u16(self.resolve(expr.name, expr.token))
            return
        if isinstance(expr, UnaryExpr):
            self.compile_expr(expr.operand)
            self.emit(OP_NEG if expr.op == "-" else OP_NOT)
            return
        if isinstance(expr, BinaryExpr):
            if expr.op == "&&":
                false_label = self.new_label("and_false")
                end_label = self.new_label("and_end")
                self.compile_expr(expr.left)
                self.emit_jump(OP_JZ, false_label)
                self.compile_expr(expr.right)
                self.emit_jump(OP_JZ, false_label)
                self.emit_const(1)
                self.emit_jump(OP_JMP, end_label)
                self.mark_label(false_label)
                self.emit_const(0)
                self.mark_label(end_label)
                return
            if expr.op == "||":
                right_label = self.new_label("or_right")
                false_label = self.new_label("or_false")
                end_label = self.new_label("or_end")
                self.compile_expr(expr.left)
                self.emit_jump(OP_JZ, right_label)
                self.emit_const(1)
                self.emit_jump(OP_JMP, end_label)
                self.mark_label(right_label)
                self.compile_expr(expr.right)
                self.emit_jump(OP_JZ, false_label)
                self.emit_const(1)
                self.emit_jump(OP_JMP, end_label)
                self.mark_label(false_label)
                self.emit_const(0)
                self.mark_label(end_label)
                return
            opcode = BINARY_OPS.get(expr.op)
            if opcode is None:
                raise self.error(f"unsupported binary operator {expr.op!r}", expr.token)
            self.compile_expr(expr.left)
            self.compile_expr(expr.right)
            self.emit(opcode)
            return
        if isinstance(expr, CallExpr):
            if expr.name not in self.functions:
                raise self.error(f"unknown function {expr.name!r}", expr.token)
            index, fn = self.functions[expr.name]
            if len(expr.args) != len(fn.params):
                raise self.error(
                    f"function {expr.name!r} expects {len(fn.params)} arguments, "
                    f"got {len(expr.args)}",
                    expr.token,
                )
            for arg in expr.args:
                self.compile_expr(arg)
            self.emit(OP_CALL)
            self.emit_u16(index)
            return
        raise CompileError(f"unsupported expression node: {expr!r}")

    def compile_block(self, statements: Sequence[Stmt]) -> None:
        self.push_scope()
        for statement in statements:
            self.compile_stmt(statement)
        self.pop_scope()

    def compile_stmt(self, stmt: Stmt) -> None:
        if isinstance(stmt, LetStmt):
            self.compile_expr(stmt.value)
            slot = self.declare(stmt.name, stmt.token)
            self.emit(OP_STORE)
            self.emit_u16(slot)
            return
        if isinstance(stmt, AssignStmt):
            slot = self.resolve(stmt.name, stmt.token)
            self.compile_expr(stmt.value)
            self.emit(OP_STORE)
            self.emit_u16(slot)
            return
        if isinstance(stmt, IfStmt):
            else_label = self.new_label("else")
            end_label = self.new_label("endif")
            self.compile_expr(stmt.condition)
            self.emit_jump(OP_JZ, else_label)
            self.compile_block(stmt.then_body)
            self.emit_jump(OP_JMP, end_label)
            self.mark_label(else_label)
            self.compile_block(stmt.else_body)
            self.mark_label(end_label)
            return
        if isinstance(stmt, WhileStmt):
            start_label = self.new_label("while_start")
            end_label = self.new_label("while_end")
            self.mark_label(start_label)
            self.compile_expr(stmt.condition)
            self.emit_jump(OP_JZ, end_label)
            self.compile_block(stmt.body)
            self.emit_jump(OP_JMP, start_label)
            self.mark_label(end_label)
            return
        if isinstance(stmt, ReturnStmt):
            self.compile_expr(stmt.value)
            self.emit(OP_RET)
            return
        raise CompileError(f"unsupported statement node: {stmt!r}")

    def compile_function(self, fn: FunctionDecl) -> None:
        entry_pc = len(self.code)
        self.scopes = []
        self.local_count = 0
        self.fixups = []
        self.labels = {}
        self.push_scope()
        for param in fn.params:
            if param in self.scopes[0]:
                raise self.error(f"duplicate parameter {param!r}", fn.token)
            self.declare(param, fn.token)
        self.push_scope()
        for stmt in fn.body:
            self.compile_stmt(stmt)
        self.pop_scope()
        self.pop_scope()
        self.emit_const(0)
        self.emit(OP_RET)
        self.resolve_fixups()
        self.function_meta.append(FunctionInfo(fn.name, len(fn.params), self.local_count, entry_pc))

    def compile(self) -> None:
        if len(self.program.functions) > 0xFFFF:
            raise CompileError("too many functions for u16 call indices")
        for fn in self.program.functions:
            self.compile_function(fn)
        if len(self.code) > 0xFFFFFFFF:
            raise CompileError("bytecode exceeds u32 length limit")

    def header(self, source_sha256: bytes) -> bytes:
        if len(source_sha256) != 32:
            raise CompileError("source_sha256 must be 32 bytes")
        header = bytearray()
        header += MAGIC
        header += struct.pack("<I", FORMAT_VERSION)
        header += source_sha256
        header += struct.pack(
            "<III",
            len(self.function_meta),
            len(self.code),
            self.entry_index,
        )
        if len(header) != HEADER_SIZE:
            raise CompileError("internal header size mismatch")
        table = bytearray()
        for info in self.function_meta:
            name_bytes = info.name.encode("utf-8")
            if not name_bytes or len(name_bytes) > 0xFFFF:
                raise CompileError("function name length exceeds u16 bound")
            table += struct.pack("<H", len(name_bytes))
            table += name_bytes
            table += struct.pack("<HHI", info.arity, info.local_count, info.entry_pc)
        return bytes(header + table + self.code)


def compile_source(source: str | bytes, *, entry: str = "main") -> bytes:
    if isinstance(source, str):
        source_bytes = source.encode("utf-8")
    else:
        source_bytes = bytes(source)
    try:
        text = source_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CompileError(f"source is not valid UTF-8: {exc}") from exc
    tokens = tokenize(text)
    program = Parser(tokens).parse_program()
    compiler = Compiler(program, entry=entry)
    compiler.compile()
    return compiler.header(hashlib.sha256(source_bytes).digest())


def decode_bytecode(data: bytes) -> Bytecode:
    data = bytes(data)
    if len(data) < HEADER_SIZE:
        raise VmError("truncated bytecode header")
    if data[:8] != MAGIC:
        raise VmError("invalid bytecode magic")
    (version,) = struct.unpack_from("<I", data, 8)
    if version != FORMAT_VERSION:
        raise VmError(f"unsupported bytecode version: {version}")
    source_sha = data[12:44]
    function_count, code_length, entry_index = struct.unpack_from("<III", data, 44)
    if function_count == 0:
        raise VmError("bytecode declares no functions")
    pos = HEADER_SIZE
    functions: list[FunctionInfo] = []
    seen_names: set[str] = set()
    for _ in range(function_count):
        if pos + 2 > len(data):
            raise VmError("truncated function table name length")
        (name_length,) = struct.unpack_from("<H", data, pos)
        pos += 2
        if name_length == 0 or pos + name_length > len(data):
            raise VmError("truncated function table name")
        try:
            name = data[pos : pos + name_length].decode("utf-8")
        except UnicodeDecodeError as exc:
            raise VmError(f"invalid function name encoding: {exc}") from exc
        pos += name_length
        if pos + 8 > len(data):
            raise VmError("truncated function table record")
        arity, local_count, entry_pc = struct.unpack_from("<HHI", data, pos)
        pos += 8
        if name in seen_names:
            raise VmError(f"duplicate function name in bytecode: {name!r}")
        seen_names.add(name)
        if arity > local_count:
            raise VmError(f"function {name!r} arity exceeds local count")
        if code_length == 0 or entry_pc >= code_length:
            raise VmError(f"function {name!r} entry pc out of bounds")
        functions.append(FunctionInfo(name, arity, local_count, entry_pc))
    if entry_index >= len(functions):
        raise VmError("entry function index out of bounds")
    if pos + code_length > len(data):
        raise VmError("truncated bytecode instruction stream")
    code = data[pos : pos + code_length]
    pos += code_length
    if pos != len(data):
        raise VmError("trailing bytes after bytecode instruction stream")
    return Bytecode(version, source_sha, entry_index, tuple(functions), code)


@dataclass
class _Frame:
    function_index: int
    pc: int
    base: int
    local_count: int


def execute_bytecode(
    data: bytes,
    *,
    max_steps: int = DEFAULT_MAX_STEPS,
    max_stack_values: int = MAX_STACK_VALUES,
    max_call_depth: int = MAX_CALL_DEPTH,
) -> dict[str, Any]:
    if (
        isinstance(max_steps, bool)
        or not isinstance(max_steps, int)
        or max_steps <= 0
    ):
        raise VmError("max_steps must be positive integer")
    if (
        isinstance(max_stack_values, bool)
        or not isinstance(max_stack_values, int)
        or max_stack_values <= 0
    ):
        raise VmError("max_stack_values must be positive integer")
    if (
        isinstance(max_call_depth, bool)
        or not isinstance(max_call_depth, int)
        or max_call_depth <= 0
    ):
        raise VmError("max_call_depth must be positive integer")
    bytecode = decode_bytecode(data)
    code = bytecode.code
    functions = bytecode.functions
    entry_function = functions[bytecode.entry_index]
    if entry_function.arity != 0:
        raise VmError("entry function must take zero arguments")
    if entry_function.local_count > max_stack_values:
        raise VmError("operand stack limit exceeded")
    stack: list[int] = [0] * entry_function.local_count
    frames: list[_Frame] = [
        _Frame(bytecode.entry_index, entry_function.entry_pc, 0, entry_function.local_count)
    ]
    steps = 0

    def operand_floor(frame: _Frame) -> int:
        return frame.base + frame.local_count

    def push_value(value: int) -> None:
        if len(stack) >= max_stack_values:
            raise VmError("operand stack limit exceeded")
        stack.append(value)

    def pop_value(frame: _Frame) -> int:
        if len(stack) <= operand_floor(frame):
            raise VmError("operand stack underflow")
        return stack.pop()

    def require_bytes(frame: _Frame, count: int) -> None:
        if frame.pc + count > len(code):
            raise VmError("truncated bytecode instruction")

    def binary_operands(frame: _Frame) -> tuple[int, int]:
        right = pop_value(frame)
        left = pop_value(frame)
        return left, right

    while frames:
        frame = frames[-1]
        if len(frames) > max_call_depth:
            raise VmError("call depth limit exceeded")
        if frame.pc >= len(code):
            raise VmError("program counter out of bounds")
        steps += 1
        if steps > max_steps:
            raise VmError(f"step limit exceeded ({max_steps})")
        opcode = code[frame.pc]
        frame.pc += 1

        if opcode == OP_CONST:
            require_bytes(frame, 8)
            (value,) = struct.unpack_from("<q", code, frame.pc)
            frame.pc += 8
            push_value(value)
        elif opcode in (OP_ADD, OP_SUB, OP_MUL, OP_DIV, OP_MOD):
            left, right = binary_operands(frame)
            if opcode == OP_ADD:
                result = left + right
            elif opcode == OP_SUB:
                result = left - right
            elif opcode == OP_MUL:
                result = left * right
            elif opcode == OP_DIV:
                if right == 0:
                    raise VmError("division by zero")
                quotient = abs(left) // abs(right)
                result = -quotient if (left < 0) != (right < 0) else quotient
            else:
                if right == 0:
                    raise VmError("modulo by zero")
                remainder = abs(left) % abs(right)
                result = -remainder if left < 0 else remainder
            push_value(wrap_i64(result))
        elif opcode == OP_NEG:
            push_value(wrap_i64(-pop_value(frame)))
        elif opcode == OP_NOT:
            push_value(1 if pop_value(frame) == 0 else 0)
        elif opcode in (OP_EQ, OP_NE, OP_LT, OP_LE, OP_GT, OP_GE):
            left, right = binary_operands(frame)
            if opcode == OP_EQ:
                flag = left == right
            elif opcode == OP_NE:
                flag = left != right
            elif opcode == OP_LT:
                flag = left < right
            elif opcode == OP_LE:
                flag = left <= right
            elif opcode == OP_GT:
                flag = left > right
            else:
                flag = left >= right
            push_value(1 if flag else 0)
        elif opcode == OP_JZ:
            require_bytes(frame, 4)
            (target,) = struct.unpack_from("<I", code, frame.pc)
            frame.pc += 4
            if target >= len(code):
                raise VmError("jump target out of bounds")
            if pop_value(frame) == 0:
                frame.pc = target
        elif opcode == OP_JMP:
            require_bytes(frame, 4)
            (target,) = struct.unpack_from("<I", code, frame.pc)
            frame.pc += 4
            if target >= len(code):
                raise VmError("jump target out of bounds")
            frame.pc = target
        elif opcode == OP_LOAD:
            require_bytes(frame, 2)
            (slot,) = struct.unpack_from("<H", code, frame.pc)
            frame.pc += 2
            if slot >= frame.local_count:
                raise VmError("local load slot out of bounds")
            push_value(stack[frame.base + slot])
        elif opcode == OP_STORE:
            require_bytes(frame, 2)
            (slot,) = struct.unpack_from("<H", code, frame.pc)
            frame.pc += 2
            if slot >= frame.local_count:
                raise VmError("local store slot out of bounds")
            value = pop_value(frame)
            stack[frame.base + slot] = value
        elif opcode == OP_CALL:
            require_bytes(frame, 2)
            (function_index,) = struct.unpack_from("<H", code, frame.pc)
            frame.pc += 2
            if function_index >= len(functions):
                raise VmError("call target out of bounds")
            if len(frames) >= max_call_depth:
                raise VmError("call depth limit exceeded")
            callee = functions[function_index]
            if len(stack) < operand_floor(frame) + callee.arity:
                raise VmError("call argument stack underflow")
            base = len(stack) - callee.arity
            new_slots = callee.local_count - callee.arity
            if len(stack) + new_slots > max_stack_values:
                raise VmError("operand stack limit exceeded")
            stack.extend([0] * new_slots)
            frames.append(_Frame(function_index, callee.entry_pc, base, callee.local_count))
        elif opcode == OP_RET:
            if len(stack) < operand_floor(frame) + 1:
                raise VmError("return without value")
            value = stack.pop()
            del stack[frame.base :]
            frames.pop()
            if not frames:
                return {
                    "result": value,
                    "steps": steps,
                    "entry": entry_function.name,
                    "functions": len(functions),
                }
            push_value(value)
        else:
            raise VmError(f"unknown opcode 0x{opcode:02x}")
    raise VmError("execution ended without returning")


def _cmd_build(args: argparse.Namespace) -> int:
    source_path = Path(args.source)
    try:
        source_bytes = source_path.read_bytes()
        bytecode = compile_source(source_bytes, entry=args.entry)
        output_path = Path(args.output)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_bytes(bytecode)
        decoded = decode_bytecode(bytecode)
        print(
            "SUCCESSOR_BUILD status=ok "
            f"entry={args.entry} functions={len(decoded.functions)} "
            f"bytes={len(bytecode)} source_sha256={sha256_bytes(source_bytes)} "
            f"artifact_sha256={sha256_bytes(bytecode)}"
        )
        return 0
    except (OSError, SuccessorError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


def _cmd_run(args: argparse.Namespace) -> int:
    try:
        data = Path(args.input).read_bytes()
        outcome = execute_bytecode(data, max_steps=args.max_steps)
        print(
            "SUCCESSOR_RUN status=ok "
            f"entry={outcome['entry']} result={outcome['result']} "
            f"steps={outcome['steps']} functions={outcome['functions']}"
        )
        return 0
    except (OSError, SuccessorError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    build = sub.add_parser("build", help="Compile successor source to canonical bytecode")
    build.add_argument("--source", required=True, help="Path to .succ source file")
    build.add_argument("--output", required=True, help="Path for .succbc bytecode artifact")
    build.add_argument("--entry", default="main", help="Entry function name (default: main)")
    build.set_defaults(func=_cmd_build)
    run = sub.add_parser("run", help="Execute successor bytecode on the bounded VM")
    run.add_argument("--input", required=True, help="Path to .succbc bytecode artifact")
    run.add_argument(
        "--max-steps",
        type=int,
        default=DEFAULT_MAX_STEPS,
        help="Maximum VM instructions before failing",
    )
    run.set_defaults(func=_cmd_run)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
