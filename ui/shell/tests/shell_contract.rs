//! Desktop workflow keyboard script, spring/reduced motion, scaling, bidi, IME,
//! screen-reader navigation, notifications, and STORE persistence/restart tests.

use auxos_block_service::{BlockDevice, BlockError, SCRATCH_SECTORS, SECTOR_SIZE, format_scratch};
use auxos_shell::{
    FileEntry, LAUNCHER_ITEMS, ShellError, ShellEvent, ShellKey, ShellState, Spring, WindowInfo,
    WindowKind, analyze_bidi, persist_shell, restore_shell, visual_text,
};
use auxos_storage_service::StorageService;

const MASTER_KEY: [u8; 32] = [0x44; 32];
type SectorBuf = [u8; SECTOR_SIZE];

#[derive(Debug, Clone)]
struct SimDisk {
    sectors: Vec<SectorBuf>,
}

impl SimDisk {
    fn new(sectors: usize) -> Self {
        Self {
            sectors: vec![[0u8; SECTOR_SIZE]; sectors],
        }
    }
}

impl BlockDevice for SimDisk {
    fn sector_count(&self) -> u32 {
        self.sectors.len() as u32
    }

    fn read_sector(&self, sector: u32, out: &mut SectorBuf) -> Result<(), BlockError> {
        let Some(value) = self.sectors.get(sector as usize) else {
            return Err(BlockError::OutOfRange);
        };
        *out = *value;
        Ok(())
    }

    fn write_sector(&mut self, sector: u32, data: &SectorBuf) -> Result<(), BlockError> {
        let Some(slot) = self.sectors.get_mut(sector as usize) else {
            return Err(BlockError::OutOfRange);
        };
        *slot = *data;
        Ok(())
    }

    fn flush(&mut self) -> Result<(), BlockError> {
        Ok(())
    }
}

fn formatted_disk() -> SimDisk {
    let mut disk = SimDisk::new(SCRATCH_SECTORS as usize);
    if format_scratch(&mut disk).is_err() {
        unreachable!()
    }
    disk
}

fn open_store(disk: SimDisk) -> StorageService<SimDisk> {
    match StorageService::open(disk, &MASTER_KEY) {
        Ok(store) => store,
        Err(_) => unreachable!(),
    }
}

fn must_ok<T, E: core::fmt::Debug>(result: Result<T, E>) -> T {
    match result {
        Ok(value) => value,
        Err(_) => unreachable!(),
    }
}

fn must_err<T, E: core::fmt::Debug>(result: Result<T, E>) -> E {
    match result {
        Ok(_) => unreachable!(),
        Err(error) => error,
    }
}

fn must_window(shell: &ShellState, kind: WindowKind) -> WindowInfo {
    match shell.window(kind) {
        Some(window) => window.clone(),
        None => unreachable!(),
    }
}

fn type_text(shell: &mut ShellState, text: &str) {
    for ch in text.chars() {
        let event = shell.handle_key(ShellKey::Char(ch));
        assert_eq!(event, ShellEvent::EditorEdited);
    }
}

fn launcher_open_kind(shell: &mut ShellState, kind: WindowKind) {
    assert_eq!(
        shell.handle_key(ShellKey::Launcher),
        ShellEvent::LauncherToggled(true)
    );
    let target_index = match LAUNCHER_ITEMS.iter().position(|&item| item == kind) {
        Some(index) => index,
        None => unreachable!(),
    };
    let mut index = 0usize;
    while index < target_index {
        let _ = shell.handle_key(ShellKey::Tab);
        index += 1;
    }
    assert_eq!(shell.launcher_selection, target_index);
    assert_eq!(
        shell.handle_key(ShellKey::Enter),
        ShellEvent::WindowOpened(kind)
    );
}

#[test]
fn keyboard_workflow_covers_launcher_windows_editor_terminal_notifications_tasks_search_workspaces()
{
    let mut shell = ShellState::new(100);
    assert_eq!(shell.current_workspace().name, "Personal");
    assert!(
        shell
            .screen_reader_announcement
            .contains("Workspace Personal")
    );
    assert_eq!(shell.scale_percent, 100);
    assert!(!shell.reduced_motion);

    // Keyboard launcher opens Editor; launcher selection announcements update.
    assert_eq!(
        shell.handle_key(ShellKey::Launcher),
        ShellEvent::LauncherToggled(true)
    );
    assert!(shell.launcher_open);
    assert!(
        shell
            .screen_reader_announcement
            .contains("Launcher open Editor")
    );
    assert_eq!(
        shell.handle_key(ShellKey::Enter),
        ShellEvent::WindowOpened(WindowKind::Editor)
    );
    assert!(!shell.launcher_open);
    assert_eq!(shell.focused_window, Some(WindowKind::Editor));
    assert_eq!(shell.windows.len(), 1);

    // Editor editing with IME preedit buffer, commit, backspace, and save.
    type_text(&mut shell, " notes");
    assert_eq!(
        shell.handle_key(ShellKey::ImePreedit('你')),
        ShellEvent::ImePreedit
    );
    assert_eq!(
        shell.handle_key(ShellKey::ImePreedit('好')),
        ShellEvent::ImePreedit
    );
    assert_eq!(shell.current_workspace().editor.preedit, "你好");
    assert!(!shell.current_workspace().editor.content.contains('你'));
    assert_eq!(
        shell.handle_key(ShellKey::ImeCommit),
        ShellEvent::ImeCommitted
    );
    assert!(shell.current_workspace().editor.preedit.is_empty());
    assert!(
        shell
            .current_workspace()
            .editor
            .content
            .ends_with(" notes你好")
    );
    assert!(shell.current_workspace().editor.dirty);
    assert_eq!(
        shell.handle_key(ShellKey::Backspace),
        ShellEvent::EditorEdited
    );
    assert!(
        shell
            .current_workspace()
            .editor
            .content
            .ends_with(" notes你")
    );
    assert_eq!(
        shell.handle_key(ShellKey::Save),
        ShellEvent::Saved("notes.md".to_string())
    );
    assert!(!shell.current_workspace().editor.dirty);
    assert!(
        shell
            .current_workspace()
            .active_file()
            .is_some_and(|file| file.content.ends_with("notes你"))
    );
    assert!(shell.screen_reader_announcement.contains("text "));
    assert!(shell.screen_reader_announcement.contains("notes你"));

    // Scaling cycles and updates window physical rects.
    assert_eq!(
        shell.handle_key(ShellKey::ScaleCycle),
        ShellEvent::ScaleChanged(125)
    );
    assert_eq!(shell.scale_percent, 125);
    let editor_window = must_window(&shell, WindowKind::Editor);
    assert_eq!(
        editor_window.logical_rect,
        WindowKind::Editor.logical_rect()
    );
    assert_eq!(editor_window.physical_rect, [50.0, 50.0, 575.0, 350.0]);

    // Reduced motion snaps opening a new window immediately.
    assert_eq!(
        shell.handle_key(ShellKey::ToggleReducedMotion),
        ShellEvent::ReducedMotionChanged(true)
    );
    launcher_open_kind(&mut shell, WindowKind::Files);
    assert_eq!(shell.focused_window, Some(WindowKind::Files));
    assert_eq!(shell.windows.len(), 2);
    assert_eq!(shell.spring.target, 80.0);
    assert_eq!(shell.spring.position, 80.0);
    assert!(shell.spring.settled);
    assert_eq!(
        shell.handle_key(ShellKey::FocusNext),
        ShellEvent::WindowFocused(WindowKind::Editor)
    );
    assert_eq!(
        shell.handle_key(ShellKey::FocusNext),
        ShellEvent::WindowFocused(WindowKind::Files)
    );
    assert_eq!(
        shell.handle_key(ShellKey::BackTab),
        ShellEvent::WindowFocused(WindowKind::Editor)
    );

    // Files window keyboard navigation opens another file in the editor.
    shell.current_workspace_mut().files.push(FileEntry {
        name: "todo.md".to_string(),
        content: "Todo items\n".to_string(),
    });
    launcher_open_kind(&mut shell, WindowKind::Files);
    assert_eq!(shell.handle_key(ShellKey::ArrowDown), ShellEvent::None);
    assert_eq!(shell.files_selection, 1);
    assert_eq!(
        shell.handle_key(ShellKey::Enter),
        ShellEvent::FileOpened("todo.md".to_string())
    );
    assert_eq!(shell.focused_window, Some(WindowKind::Editor));
    assert_eq!(shell.current_workspace().editor.content, "Todo items\n");
    // Switch back to notes.md via Files arrow selection, then search finds edited notes.
    launcher_open_kind(&mut shell, WindowKind::Files);
    assert_eq!(shell.handle_key(ShellKey::ArrowUp), ShellEvent::None);
    assert_eq!(
        shell.handle_key(ShellKey::Enter),
        ShellEvent::FileOpened("notes.md".to_string())
    );
    assert!(shell.current_workspace().editor.content.contains("notes你"));

    // Close focused window, then open Search by shortcut and search current workspace files.
    assert_eq!(
        shell.handle_key(ShellKey::CloseWindow),
        ShellEvent::WindowClosed(WindowKind::Editor)
    );
    assert_eq!(
        shell.handle_key(ShellKey::Search),
        ShellEvent::WindowOpened(WindowKind::Search)
    );
    for ch in "todo".chars() {
        let event = shell.handle_key(ShellKey::Char(ch));
        assert!(matches!(event, ShellEvent::SearchUpdated(_)));
    }
    assert_eq!(shell.search_results, vec!["todo.md".to_string()]);
    assert_eq!(
        shell.handle_key(ShellKey::Enter),
        ShellEvent::FileOpened("todo.md".to_string())
    );
    assert_eq!(shell.focused_window, Some(WindowKind::Editor));

    // Terminal shortcut: allowlisted commands, notifications, task inspector launch.
    assert_eq!(
        shell.handle_key(ShellKey::Terminal),
        ShellEvent::WindowOpened(WindowKind::Terminal)
    );
    for ch in "ls".chars() {
        assert_eq!(shell.handle_key(ShellKey::Char(ch)), ShellEvent::None);
    }
    let ls_event = shell.handle_key(ShellKey::Enter);
    assert!(
        matches!(ls_event, ShellEvent::TerminalOutput(ref output) if output.contains("notes.md") && output.contains("todo.md"))
    );
    for ch in "notify build complete".chars() {
        assert_eq!(shell.handle_key(ShellKey::Char(ch)), ShellEvent::None);
    }
    let notification_event = shell.handle_key(ShellKey::Enter);
    assert!(matches!(
        notification_event,
        ShellEvent::TerminalOutput(ref output) if output.contains("notification 1 queued")
    ));
    assert_eq!(shell.notifications.len(), 1);
    assert_eq!(shell.unread_notifications(), 1);
    assert_eq!(
        shell.handle_key(ShellKey::DismissNotification),
        ShellEvent::NotificationDismissed(1)
    );
    assert_eq!(shell.unread_notifications(), 0);
    for ch in "tasks".chars() {
        assert_eq!(shell.handle_key(ShellKey::Char(ch)), ShellEvent::None);
    }
    let tasks_event = shell.handle_key(ShellKey::Enter);
    assert!(matches!(
        tasks_event,
        ShellEvent::TerminalOutput(ref output) if output.contains("task inspector opened")
    ));
    assert_eq!(shell.focused_window, Some(WindowKind::Tasks));
    assert!(shell.window(WindowKind::Tasks).is_some());
    assert_eq!(
        shell.handle_key(ShellKey::Enter),
        ShellEvent::TaskSelection(1)
    );
    assert!(
        shell
            .screen_reader_announcement
            .contains("Task Inspector selected STORE")
    );

    // Inspector shortcut and accessibility tree/screen-reader order.
    assert_eq!(
        shell.handle_key(ShellKey::Inspector),
        ShellEvent::WindowOpened(WindowKind::Tasks)
    );
    let accessible = shell.accessibility_elements();
    assert!(
        accessible
            .iter()
            .any(|line| line.contains("workspace: Personal"))
    );
    assert!(
        accessible
            .iter()
            .any(|line| line.contains("window: Task Inspector focused"))
    );
    assert!(
        accessible
            .iter()
            .any(|line| line.contains("window: Editor "))
    );
    assert!(
        accessible
            .iter()
            .any(|line| line.contains("editor: Todo items"))
    );
    assert!(
        accessible
            .iter()
            .any(|line| line.contains("task: DIRECT passed"))
    );

    // Workspace switching preserves per-workspace editor contents.
    assert_eq!(
        shell.handle_key(ShellKey::WorkspaceNext),
        ShellEvent::WorkspaceSwitched(1)
    );
    assert_eq!(shell.current_workspace().name, "Project");
    assert_eq!(shell.current_workspace().editor.content, "Project plan\n");
    assert_eq!(
        shell.handle_key(ShellKey::WorkspaceNext),
        ShellEvent::WorkspaceSwitched(0)
    );
    assert_eq!(shell.current_workspace().name, "Personal");
    assert!(
        shell.current_workspace().files[0]
            .content
            .contains("notes你")
    );
}

#[test]
fn spring_reduced_motion_scaling_and_bidi_layout_rules() {
    let mut spring = Spring::new(0.0);
    spring.set_target(100.0, false);
    assert!(!spring.settled);
    let mut intermediate_seen = false;
    let mut step = 0usize;
    while step < 20 {
        spring.step(0.016, false);
        assert!(spring.position >= 0.0);
        if spring.position > 0.0 && spring.position < 100.0 {
            intermediate_seen = true;
        }
        step += 1;
    }
    assert!(
        intermediate_seen,
        "normal spring should animate through intermediate positions"
    );
    step = 0;
    while step < 300 {
        spring.step(0.016, false);
        step += 1;
    }
    assert!(spring.settled);
    assert!((spring.position - 100.0).abs() < 0.01);
    assert_eq!(spring.velocity, 0.0);

    // Zero/invalid timestep is ignored; reduced motion snaps immediately with no overshoot.
    let before = spring.position;
    spring.step(0.0, false);
    spring.step(f32::NAN, false);
    assert_eq!(spring.position, before);
    spring.set_target(250.0, false);
    spring.step(0.016, true);
    assert_eq!(spring.position, 250.0);
    assert_eq!(spring.velocity, 0.0);
    assert!(spring.settled);
    let mut snapped = Spring::new(0.0);
    snapped.set_target(42.0, true);
    assert_eq!(snapped.position, 42.0);
    assert!(snapped.settled);

    // Scaling cycles logical -> physical dimensions.
    let mut shell = ShellState::new(0);
    assert_eq!(
        shell.scaled_rect([100.0, 100.0, 200.0, 100.0]),
        [100.0, 100.0, 200.0, 100.0]
    );
    assert_eq!(
        shell.handle_key(ShellKey::ScaleCycle),
        ShellEvent::ScaleChanged(125)
    );
    assert_eq!(
        shell.scaled_rect([100.0, 100.0, 200.0, 100.0]),
        [125.0, 125.0, 250.0, 125.0]
    );
    assert_eq!(
        shell.handle_key(ShellKey::ScaleCycle),
        ShellEvent::ScaleChanged(150)
    );
    assert_eq!(
        shell.scaled_rect([100.0, 100.0, 200.0, 100.0]),
        [150.0, 150.0, 300.0, 150.0]
    );
    assert_eq!(
        shell.handle_key(ShellKey::ScaleCycle),
        ShellEvent::ScaleChanged(100)
    );

    // Bidirectional text: logical order stays intact; runs/visual order reflect RTL.
    let ltr_first = "abc אבג";
    let parsed = analyze_bidi(ltr_first);
    assert!(!parsed.base_rtl);
    assert_eq!(parsed.runs.len(), 2);
    assert!(!parsed.runs[0].rtl);
    assert_eq!(parsed.runs[0].text, "abc ");
    assert!(parsed.runs[1].rtl);
    assert_eq!(parsed.runs[1].text, "אבג");
    assert_eq!(visual_text(ltr_first), "abc גבא");
    let rtl_first = "אבג abc";
    let parsed_rtl = analyze_bidi(rtl_first);
    assert!(parsed_rtl.base_rtl);
    assert_eq!(parsed_rtl.runs.len(), 2);
    assert!(parsed_rtl.runs[0].rtl);
    assert_eq!(parsed_rtl.runs[0].text, "אבג ");
    assert!(!parsed_rtl.runs[1].rtl);
    assert_eq!(parsed_rtl.runs[1].text, "abc");
    assert_eq!(visual_text(rtl_first), "abc גבא");

    // Editor stores logical bidi text; screen-reader announcement reads logical order.
    let mut shell = ShellState::new(0);
    launcher_open_kind(&mut shell, WindowKind::Editor);
    type_text(&mut shell, " abc אבג");
    assert!(
        shell
            .current_workspace()
            .editor
            .content
            .ends_with(" abc אבג")
    );
    assert!(shell.screen_reader_announcement.contains("abc אבג"));
    assert!(shell.accessibility_elements()[3].contains("abc אבג"));
}

#[test]
fn persistent_edits_survive_restart_via_encrypted_store_snapshot() {
    let mut store = open_store(formatted_disk());
    must_ok(store.create_domain(1));
    must_ok(store.create_branch(1, 1));

    let mut shell = ShellState::new(100);
    launcher_open_kind(&mut shell, WindowKind::Editor);
    type_text(&mut shell, " Release");
    assert_eq!(
        shell.handle_key(ShellKey::ImePreedit('你')),
        ShellEvent::ImePreedit
    );
    assert_eq!(
        shell.handle_key(ShellKey::ImeCommit),
        ShellEvent::ImeCommitted
    );
    assert_eq!(
        shell.handle_key(ShellKey::Save),
        ShellEvent::Saved("notes.md".to_string())
    );
    assert_eq!(
        shell.handle_key(ShellKey::ScaleCycle),
        ShellEvent::ScaleChanged(125)
    );
    assert_eq!(
        shell.handle_key(ShellKey::ToggleReducedMotion),
        ShellEvent::ReducedMotionChanged(true)
    );
    launcher_open_kind(&mut shell, WindowKind::Files);
    let search_event = shell.handle_key(ShellKey::Search);
    assert_eq!(search_event, ShellEvent::WindowOpened(WindowKind::Search));
    assert_eq!(shell.focused_window, Some(WindowKind::Search));

    let session_len = must_ok(persist_shell(&shell, &mut store, 1, 1));
    assert!(session_len > 16 && session_len <= auxos_shell::MAX_OBJECT_BYTES);
    assert_eq!(
        must_err(persist_shell(&shell, &mut store, 1, 1)),
        ShellError::BranchNotEmpty
    );

    // Simulate restart: drop the service, clone the durable medium, reopen and restore.
    let disk = store.into_device();
    let mut restored_store = open_store(disk.clone());
    let restored = must_ok(restore_shell(&restored_store, 1, 1));
    assert_eq!(restored.current_workspace, shell.current_workspace);
    assert_eq!(
        restored.current_workspace().name,
        shell.current_workspace().name
    );
    assert_eq!(
        restored.current_workspace().files.len(),
        shell.current_workspace().files.len()
    );
    assert_eq!(restored.current_workspace().files[0].name, "notes.md");
    assert_eq!(
        restored.current_workspace().files[0].content,
        shell.current_workspace().files[0].content
    );
    assert_eq!(
        restored.current_workspace().editor.content,
        shell.current_workspace().editor.content
    );
    assert_eq!(
        restored.current_workspace().editor.cursor_byte,
        shell.current_workspace().editor.cursor_byte
    );
    assert_eq!(restored.scale_percent, 125);
    assert!(restored.reduced_motion);
    assert_eq!(restored.windows.len(), shell.windows.len());
    assert_eq!(restored.focused_window, shell.focused_window);
    assert_eq!(restored.focused_window, Some(WindowKind::Search));
    assert_eq!(
        must_window(&restored, WindowKind::Editor).physical_rect,
        [50.0, 50.0, 575.0, 350.0]
    );
    assert!(
        restored
            .screen_reader_announcement
            .contains("Search window")
    );

    // A second edit persists to a fresh branch and restores across another restart.
    let mut restored = restored;
    launcher_open_kind(&mut restored, WindowKind::Editor);
    assert_eq!(restored.focused_window, Some(WindowKind::Editor));
    type_text(&mut restored, "!");
    assert_eq!(
        restored.handle_key(ShellKey::Save),
        ShellEvent::Saved("notes.md".to_string())
    );
    must_ok(restored_store.create_branch(1, 2));
    let _ = must_ok(persist_shell(&restored, &mut restored_store, 1, 2));
    let disk2 = restored_store.into_device();
    let reopened = open_store(disk2);
    let restored2 = must_ok(restore_shell(&reopened, 1, 2));
    assert!(
        restored2.current_workspace().files[0]
            .content
            .ends_with('!')
    );
    assert!(restored2.current_workspace().editor.content.ends_with('!'));
    assert_eq!(
        must_err(restore_shell(&reopened, 1, 99)),
        ShellError::CorruptState
    );

    println!(
        "SHELL_DRILL status=pass keyboard_workflow=1 launcher=1 windows=1 files=1 search=1 editor=1 terminal=1 task_inspector=1 notifications=1 workspaces=1 ime=1 scaling=1 bidi=1 screen_reader=1 reduced_motion=1 persistence_restart=1 store_branch=1"
    );
}
