use core::fmt;

use crate::types::{CounterSources, DeviceProfile, DriverError, Identity, JobReceipt, SafetyClass};
use crate::{
    ENGINE_ERROR_BOUND_CYCLES, MAX_JOB_BYTES, MAX_ROUNDS, PHYSICAL_BLOCKER_REASON,
    PHYSICAL_QUALIFICATION_STATUS, QUALIFICATION_STATUS, REPORT_FORMAT_VERSION,
    TRANSFER_ERROR_BOUND_BYTES, digest_bytes,
};

const REF_ENGINE_SETUP_CYCLES: u64 = 8;
const REF_ENGINE_CYCLES_PER_BYTE_ROUND: u64 = 3;

/// Independent reference measurement for one bounded workload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReferenceMeasurement {
    pub output_len: usize,
    pub output_digest: u64,
    pub engine_cycles: u64,
    pub transfer_bytes_in: u64,
    pub transfer_bytes_out: u64,
    pub residency_cycles: u64,
}

/// Published report comparing simulated device counters with the independent reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReferenceReport {
    pub device_id: Identity,
    pub exclusive: bool,
    pub unsafe_to_share: bool,
    pub generation: u64,
    pub job_id: u64,
    pub result_match: bool,
    pub output_digest: u64,
    pub output_len: usize,
    pub memory_cleared_bytes: u64,
    pub engine_measured_cycles: u64,
    pub engine_reference_cycles: u64,
    pub engine_abs_error_cycles: u64,
    pub engine_error_bound_cycles: u64,
    pub engine_bound_ok: bool,
    pub transfer_in_measured_bytes: u64,
    pub transfer_in_reference_bytes: u64,
    pub transfer_in_abs_error_bytes: u64,
    pub transfer_in_error_bound_bytes: u64,
    pub transfer_in_bound_ok: bool,
    pub transfer_out_measured_bytes: u64,
    pub transfer_out_reference_bytes: u64,
    pub transfer_out_abs_error_bytes: u64,
    pub transfer_out_error_bound_bytes: u64,
    pub transfer_out_bound_ok: bool,
    pub residency_measured_cycles: u64,
    pub residency_reference_cycles: u64,
    pub residency_abs_error_cycles: u64,
    pub residency_error_bound_cycles: u64,
    pub residency_bound_ok: bool,
    pub queue_wait_measured_cycles: u64,
    pub counters: CounterSources,
}

impl ReferenceReport {
    /// Computes and compares an independent reference measurement with one receipt.
    ///
    /// Rejects receipts whose lengths/rounds disagree with the supplied workload or whose counter
    /// provenance does not match the device profile.
    pub fn from_execution(
        profile: &DeviceProfile,
        receipt: &JobReceipt,
        input: &[u8],
        rounds: u16,
        output: &[u8],
    ) -> Result<Self, DriverError> {
        let input_len = input.len();
        if input_len == 0
            || input_len > MAX_JOB_BYTES
            || rounds == 0
            || rounds > MAX_ROUNDS
            || receipt.input_len != input_len
            || receipt.output_len != input_len
            || receipt.rounds != rounds
            || receipt.counters != profile.counters
            || output.len() != input_len
        {
            return Err(DriverError::ReportMismatch);
        }
        let mut reference_output = [0u8; MAX_JOB_BYTES];
        let measurement = reference_measure(input, rounds, &mut reference_output)?;
        let reference_slice = reference_output
            .get(..input_len)
            .ok_or(DriverError::ReportMismatch)?;
        let actual_digest = digest_bytes(output);
        let result_match = reference_slice == output
            && receipt.output_digest == actual_digest
            && receipt.output_digest == measurement.output_digest;
        let engine_measured_cycles = receipt.engine_cycles;
        let engine_reference_cycles = measurement.engine_cycles;
        let engine_abs_error_cycles = engine_measured_cycles.abs_diff(engine_reference_cycles);
        let engine_error_bound_cycles = ENGINE_ERROR_BOUND_CYCLES;
        let engine_bound_ok = engine_abs_error_cycles <= engine_error_bound_cycles;
        let transfer_in_measured_bytes = receipt.transfer_bytes_in;
        let transfer_in_reference_bytes = measurement.transfer_bytes_in;
        let transfer_in_abs_error_bytes =
            transfer_in_measured_bytes.abs_diff(transfer_in_reference_bytes);
        let transfer_in_error_bound_bytes = TRANSFER_ERROR_BOUND_BYTES;
        let transfer_in_bound_ok = transfer_in_abs_error_bytes <= transfer_in_error_bound_bytes;
        let transfer_out_measured_bytes = receipt.transfer_bytes_out;
        let transfer_out_reference_bytes = measurement.transfer_bytes_out;
        let transfer_out_abs_error_bytes =
            transfer_out_measured_bytes.abs_diff(transfer_out_reference_bytes);
        let transfer_out_error_bound_bytes = TRANSFER_ERROR_BOUND_BYTES;
        let transfer_out_bound_ok = transfer_out_abs_error_bytes <= transfer_out_error_bound_bytes;
        let residency_measured_cycles = receipt.residency_cycles;
        let residency_reference_cycles = measurement.residency_cycles;
        let residency_abs_error_cycles =
            residency_measured_cycles.abs_diff(residency_reference_cycles);
        let residency_error_bound_cycles = ENGINE_ERROR_BOUND_CYCLES;
        let residency_bound_ok = residency_abs_error_cycles <= residency_error_bound_cycles;
        Ok(Self {
            device_id: profile.device_id,
            exclusive: profile.safety_class() == SafetyClass::Exclusive,
            unsafe_to_share: profile.unsafe_to_share,
            generation: receipt.device_generation,
            job_id: receipt.job_id,
            result_match,
            output_digest: actual_digest,
            output_len: input_len,
            memory_cleared_bytes: receipt.memory_cleared_bytes,
            engine_measured_cycles,
            engine_reference_cycles,
            engine_abs_error_cycles,
            engine_error_bound_cycles,
            engine_bound_ok,
            transfer_in_measured_bytes,
            transfer_in_reference_bytes,
            transfer_in_abs_error_bytes,
            transfer_in_error_bound_bytes,
            transfer_in_bound_ok,
            transfer_out_measured_bytes,
            transfer_out_reference_bytes,
            transfer_out_abs_error_bytes,
            transfer_out_error_bound_bytes,
            transfer_out_bound_ok,
            residency_measured_cycles,
            residency_reference_cycles,
            residency_abs_error_cycles,
            residency_error_bound_cycles,
            residency_bound_ok,
            queue_wait_measured_cycles: receipt.queue_wait_cycles,
            counters: receipt.counters,
        })
    }

    /// True only when output and every published error bound matched under simulation, the
    /// reported cleared bytes equal the job length, measured engine/transfer/residency counters
    /// are internally consistent, and no counter source is unavailable.
    pub fn simulated_ok(&self) -> bool {
        let memory_cleared_ok =
            u64::try_from(self.output_len).ok() == Some(self.memory_cleared_bytes);
        let residency_consistent = self
            .engine_measured_cycles
            .checked_add(self.transfer_in_measured_bytes)
            .and_then(|total| total.checked_add(self.transfer_out_measured_bytes))
            == Some(self.residency_measured_cycles);
        self.result_match
            && self.engine_bound_ok
            && self.transfer_in_bound_ok
            && self.transfer_out_bound_ok
            && self.residency_bound_ok
            && memory_cleared_ok
            && residency_consistent
            && !self.counters.any_unavailable()
    }

    pub fn status(&self) -> &'static str {
        if self.simulated_ok() {
            "pass_simulated"
        } else {
            "fail_simulated"
        }
    }

    /// Physical qualification is always blocked for this simulation-only driver.
    pub const fn physical_qualified(&self) -> bool {
        false
    }

    /// Renders the versioned deterministic key=value report into `buffer`.
    pub fn render(&self, buffer: &mut [u8]) -> Result<usize, DriverError> {
        let mut writer = SliceWriter::new(buffer);
        self.render_to(&mut writer)
            .map_err(|_| DriverError::BufferTooSmall)?;
        Ok(writer.len())
    }

    fn render_to<W: fmt::Write>(&self, writer: &mut W) -> fmt::Result {
        writeln!(
            writer,
            "GPU_REFERENCE_REPORT version={} qualification={} physical_qualification={} reason={}",
            REPORT_FORMAT_VERSION,
            QUALIFICATION_STATUS,
            PHYSICAL_QUALIFICATION_STATUS,
            PHYSICAL_BLOCKER_REASON
        )?;
        writeln!(
            writer,
            "device_id={} exclusive={} unsafe_to_share={} generation={} job_id={}",
            self.device_id.as_str(),
            u8::from(self.exclusive),
            u8::from(self.unsafe_to_share),
            self.generation,
            self.job_id
        )?;
        writeln!(
            writer,
            "result_match={} output_digest=0x{:016x} output_len={} memory_cleared_bytes={}",
            u8::from(self.result_match),
            self.output_digest,
            self.output_len,
            self.memory_cleared_bytes
        )?;
        writeln!(
            writer,
            "engine_measured_cycles={} engine_reference_cycles={} engine_abs_error_cycles={} engine_error_bound_cycles={} engine_bound_ok={} engine_source={}",
            self.engine_measured_cycles,
            self.engine_reference_cycles,
            self.engine_abs_error_cycles,
            self.engine_error_bound_cycles,
            u8::from(self.engine_bound_ok),
            self.counters.engine.as_str()
        )?;
        writeln!(
            writer,
            "transfer_in_measured_bytes={} transfer_in_reference_bytes={} transfer_in_abs_error_bytes={} transfer_in_error_bound_bytes={} transfer_in_bound_ok={} transfer_source={}",
            self.transfer_in_measured_bytes,
            self.transfer_in_reference_bytes,
            self.transfer_in_abs_error_bytes,
            self.transfer_in_error_bound_bytes,
            u8::from(self.transfer_in_bound_ok),
            self.counters.transfer.as_str()
        )?;
        writeln!(
            writer,
            "transfer_out_measured_bytes={} transfer_out_reference_bytes={} transfer_out_abs_error_bytes={} transfer_out_error_bound_bytes={} transfer_out_bound_ok={} transfer_source={}",
            self.transfer_out_measured_bytes,
            self.transfer_out_reference_bytes,
            self.transfer_out_abs_error_bytes,
            self.transfer_out_error_bound_bytes,
            u8::from(self.transfer_out_bound_ok),
            self.counters.transfer.as_str()
        )?;
        writeln!(
            writer,
            "residency_measured_cycles={} residency_reference_cycles={} residency_abs_error_cycles={} residency_error_bound_cycles={} residency_bound_ok={} residency_source={}",
            self.residency_measured_cycles,
            self.residency_reference_cycles,
            self.residency_abs_error_cycles,
            self.residency_error_bound_cycles,
            u8::from(self.residency_bound_ok),
            self.counters.residency.as_str()
        )?;
        writeln!(
            writer,
            "queue_wait_measured_cycles={} queue_wait_source={}",
            self.queue_wait_measured_cycles,
            self.counters.queue_wait.as_str()
        )?;
        writeln!(
            writer,
            "status={} physical_qualification={}",
            self.status(),
            PHYSICAL_QUALIFICATION_STATUS
        )
    }
}

struct SliceWriter<'a> {
    buffer: &'a mut [u8],
    len: usize,
}

impl<'a> SliceWriter<'a> {
    fn new(buffer: &'a mut [u8]) -> Self {
        Self { buffer, len: 0 }
    }

    fn len(&self) -> usize {
        self.len
    }
}

impl fmt::Write for SliceWriter<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let end = self.len.checked_add(s.len()).ok_or(fmt::Error)?;
        let dst = self.buffer.get_mut(self.len..end).ok_or(fmt::Error)?;
        dst.copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

/// Runs the independent scalar reference workload and computes exact reference costs.
pub fn reference_measure(
    input: &[u8],
    rounds: u16,
    out: &mut [u8],
) -> Result<ReferenceMeasurement, DriverError> {
    let input_len = input.len();
    if input_len == 0 || input_len > MAX_JOB_BYTES {
        return Err(DriverError::InvalidJobPayload);
    }
    if rounds == 0 || rounds > MAX_ROUNDS {
        return Err(DriverError::InvalidJobRounds);
    }
    let dst = out
        .get_mut(..input_len)
        .ok_or(DriverError::BufferTooSmall)?;
    for (index, input_byte) in input.iter().enumerate() {
        let index_byte = u8::try_from(index).map_err(|_| DriverError::CounterOverflow)?;
        let mut value = *input_byte;
        for round in 1..=rounds {
            let round_byte = u8::try_from(round).map_err(|_| DriverError::InvalidJobRounds)?;
            value = value
                .wrapping_mul(31)
                .wrapping_add(index_byte.wrapping_mul(17))
                .wrapping_add(round_byte.wrapping_mul(0x5a))
                .rotate_left(1);
        }
        let slot = dst.get_mut(index).ok_or(DriverError::BufferTooSmall)?;
        *slot = value;
    }
    let output_slice = out.get(..input_len).ok_or(DriverError::BufferTooSmall)?;
    let bytes = u64::try_from(input_len).map_err(|_| DriverError::CounterOverflow)?;
    let rounds_u64 = u64::from(rounds);
    let per_round = bytes
        .checked_mul(rounds_u64)
        .ok_or(DriverError::CounterOverflow)?;
    let operations = per_round
        .checked_mul(REF_ENGINE_CYCLES_PER_BYTE_ROUND)
        .ok_or(DriverError::CounterOverflow)?;
    let engine_cycles = REF_ENGINE_SETUP_CYCLES
        .checked_add(operations)
        .ok_or(DriverError::CounterOverflow)?;
    let transfer_bytes_in = bytes;
    let transfer_bytes_out = bytes;
    let transfer_total = transfer_bytes_in
        .checked_add(transfer_bytes_out)
        .ok_or(DriverError::CounterOverflow)?;
    let residency_cycles = transfer_total
        .checked_add(engine_cycles)
        .ok_or(DriverError::CounterOverflow)?;
    Ok(ReferenceMeasurement {
        output_len: input_len,
        output_digest: digest_bytes(output_slice),
        engine_cycles,
        transfer_bytes_in,
        transfer_bytes_out,
        residency_cycles,
    })
}
