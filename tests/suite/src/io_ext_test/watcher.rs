use alloc::vec::Vec;
use dotrs::System::IO::{
    Directory, File, FileSystemWatcher, FileSystemWatcherOptions, IoErrorKind, PollingWatcher,
    PollingWatcherOptions, TempDirectory, WatchEvent, WatchEventKind,
};
use dotrs::System::Threading::{CancellationTokenSource, Task, block_on, sleep_ms, spawn_thread};
use dotrs::System::TimeSpan;

use super::check;

fn drain_queued_events(watcher: &mut FileSystemWatcher) {
    while let Ok(Some(_)) = watcher.try_next_event() {}
}

fn wait_matching_event(
    watcher: &mut FileSystemWatcher,
    timeout_ms: u64,
    mut pred: impl FnMut(&WatchEvent) -> bool,
) -> Option<WatchEvent> {
    let deadline = dotrs_pal::now_nanos().saturating_add(timeout_ms.saturating_mul(1_000_000));
    loop {
        let now = dotrs_pal::now_nanos();
        if now >= deadline {
            return None;
        }
        let rem_ms = deadline.saturating_sub(now).div_ceil(1_000_000).max(1) as i64;
        match watcher.next_event_timeout(TimeSpan::from_millis(rem_ms)) {
            Ok(Some(ev)) => {
                if pred(&ev) {
                    return Some(ev);
                }
            }
            Ok(None) => return None,
            Err(_) => return None,
        }
    }
}

fn test_polling_watcher_immediate_and_cancel() {
    let temp = TempDirectory::create().unwrap();
    let root = temp.path().to_path_buf();

    // 不在パス・負の settle_time バリデーション
    let missing_err = PollingWatcher::create(root.join("missing"), PollingWatcherOptions::new())
        .err()
        .map(|e| e.kind());
    let neg_settle_err = PollingWatcher::create(
        &root,
        PollingWatcherOptions::new().with_settle_time(Some(TimeSpan::from_millis(-1))),
    )
    .err()
    .map(|e| e.kind());

    let mut watcher = PollingWatcher::create(&root, PollingWatcherOptions::new()).unwrap();
    let initial_empty = watcher.poll_events().unwrap().is_empty();

    // サブフォルダ・ファイル作成 → 内容変更 → 削除
    let sub = root.join("sub");
    Directory::create_all(&sub).unwrap();
    let target = sub.join("hello.txt");
    File::write_all_text(&target, "v1").unwrap();

    let created_events = watcher.poll_events().unwrap();
    let has_sub_created = created_events
        .iter()
        .any(|e| e.kind == WatchEventKind::Created && e.path == sub);
    let has_file_created = created_events
        .iter()
        .any(|e| e.kind == WatchEventKind::Created && e.path == target);

    sleep_ms(15);
    File::write_all_text(&target, "v2_updated_payload").unwrap();
    let modified_events = watcher.poll_events().unwrap();
    let has_modified = modified_events
        .iter()
        .any(|e| e.kind == WatchEventKind::Modified && e.path == target);

    File::delete(&target).unwrap();
    let removed_events = watcher.poll_events().unwrap();
    let has_removed = removed_events
        .iter()
        .any(|e| e.kind == WatchEventKind::Removed && e.path == target);

    // recursive = false では直下のみ検出しサブフォルダ内を無視すること
    let mut non_rec = PollingWatcher::create(
        &root,
        PollingWatcherOptions::new().with_recursive(false),
    )
    .unwrap();
    let nested_ignored = sub.join("ignored.txt");
    let top_file = root.join("top.txt");
    File::write_all_text(&nested_ignored, "ignored").unwrap();
    File::write_all_text(&top_file, "top").unwrap();
    let non_rec_events = non_rec.poll_events().unwrap();
    let non_rec_ok = non_rec_events
        .iter()
        .any(|e| e.kind == WatchEventKind::Created && e.path == top_file)
        && !non_rec_events.iter().any(|e| e.path == nested_ignored);

    // 既存変化を同期したうえで next_events_async と CancellationToken 中断を検証する
    let _ = watcher.poll_events().unwrap();
    let async_target = root.join("async_poll.txt");
    let async_target_bg = async_target.clone();
    let async_events = block_on(async {
        let writer = Task::run(move || {
            sleep_ms(20);
            File::write_all_text(&async_target_bg, "async").unwrap();
        });
        let (evs, ()) = Task::when_all(
            watcher.next_events_async(TimeSpan::from_millis(10)),
            writer,
        )
        .await;
        evs.unwrap()
    });
    let async_created_ok = async_events
        .iter()
        .any(|e| e.kind == WatchEventKind::Created && e.path == async_target);

    let cts = CancellationTokenSource::new();
    let token = cts.token();
    let cancel_start = dotrs_pal::now_micros();
    cts.cancel_after_ms(25);
    let cancel_res = block_on(watcher.next_events_with_token_async(TimeSpan::from_millis(500), &token));
    let cancel_elapsed = dotrs_pal::now_micros().saturating_sub(cancel_start);
    let cancel_ok = cancel_res.err().map(|e| e.kind()) == Some(IoErrorKind::OperationCanceled)
        && cancel_elapsed < 1_000_000;

    check(
        missing_err == Some(IoErrorKind::NotFound)
            && neg_settle_err == Some(IoErrorKind::InvalidInput)
            && initial_empty
            && has_sub_created
            && has_file_created
            && has_modified
            && has_removed
            && non_rec_ok
            && async_created_ok
            && cancel_ok,
        "PollingWatcher (即時検出・非再帰・非同期・CancellationToken中断)",
    );
}

fn test_polling_watcher_settle_time() {
    let temp = TempDirectory::create().unwrap();
    let root = temp.path().to_path_buf();

    let mut watcher = PollingWatcher::create(
        &root,
        PollingWatcherOptions::new().with_settle_time(Some(TimeSpan::from_millis(50))),
    )
    .unwrap();

    let settled = root.join("settled.txt");
    let ephemeral = root.join("ephemeral.tmp");
    File::write_all_text(&settled, "initial_data").unwrap();
    File::write_all_text(&ephemeral, "short_lived").unwrap();

    // 書き込み直後は保留されるため空であること
    let immediate = watcher.poll_events().unwrap();
    let immediate_empty = immediate.is_empty();

    // 安定待機中に削除された一時ファイルは Created 発火しないこと
    File::delete(&ephemeral).unwrap();
    sleep_ms(65);
    let after_settle: Vec<WatchEvent> = watcher.poll_events().unwrap();
    let create_settled_ok = after_settle.len() == 1
        && after_settle
            .first()
            .is_some_and(|e| e.kind == WatchEventKind::Created && e.path == settled);

    // 更新時も直後は保留（空）で、65ms 経過後に Modified が発火すること
    File::write_all_text(&settled, "modified_longer_payload").unwrap();
    let mod_immediate_empty = watcher.poll_events().unwrap().is_empty();
    sleep_ms(65);
    let after_mod_settle = watcher.poll_events().unwrap();
    let mod_settled_ok = after_mod_settle.len() == 1
        && after_mod_settle
            .first()
            .is_some_and(|e| e.kind == WatchEventKind::Modified && e.path == settled);

    check(
        immediate_empty && create_settled_ok && mod_immediate_empty && mod_settled_ok,
        "PollingWatcher (settle_time 安定待機・一時消滅ファイル抑止・更新確定)",
    );
}

fn test_file_system_watcher_native_and_cancel() {
    let temp = TempDirectory::create().unwrap();
    let root = temp.path().to_path_buf();

    let missing_err =
        FileSystemWatcher::create(root.join("missing"), FileSystemWatcherOptions::new())
            .err()
            .map(|e| e.kind());

    let mut watcher =
        FileSystemWatcher::create(&root, FileSystemWatcherOptions::new()).unwrap();
    let initial_none = watcher.try_next_event().unwrap().is_none();

    // 1. サブフォルダ作成直後のネストファイル作成（再帰監視・動的 watch 追従）
    let nested_dir = root.join("deep").join("nested");
    Directory::create_all(&nested_dir).unwrap();
    let file_a = nested_dir.join("item.txt");
    File::write_all_text(&file_a, "hello").unwrap();

    let created_ok = wait_matching_event(&mut watcher, 3_000, |e| {
        e.kind == WatchEventKind::Created && e.path == file_a
    })
    .is_some();

    // 2. ファイル更新
    drain_queued_events(&mut watcher);
    File::append_all_text(&file_a, "_appended_bytes").unwrap();
    let modified_ok = wait_matching_event(&mut watcher, 3_000, |e| {
        e.kind == WatchEventKind::Modified && e.path == file_a
    })
    .is_some();

    // 3. リネーム（Renamed の path / old_path 結合検証）
    drain_queued_events(&mut watcher);
    let file_b = nested_dir.join("renamed.txt");
    File::rename(&file_a, &file_b).unwrap();
    let renamed_ok = wait_matching_event(&mut watcher, 3_000, |e| {
        e.kind == WatchEventKind::Renamed
            && e.path == file_b
            && e.old_path.as_ref() == Some(&file_a)
    })
    .is_some();

    // 4. 削除
    drain_queued_events(&mut watcher);
    File::delete(&file_b).unwrap();
    let removed_ok = wait_matching_event(&mut watcher, 3_000, |e| {
        e.kind == WatchEventKind::Removed && e.path == file_b
    })
    .is_some();

    // 5. 非同期受信（next_event_async）と CancellationToken による即時中断
    drain_queued_events(&mut watcher);
    let async_file = root.join("async_native.txt");
    let async_file_bg = async_file.clone();
    let bg = spawn_thread(move || {
        sleep_ms(20);
        let _ = File::write_all_text(&async_file_bg, "native");
    });
    let async_ev = block_on(async {
        loop {
            let ev = watcher.next_event_async().await.unwrap();
            if ev.kind == WatchEventKind::Created && ev.path == async_file {
                break ev;
            }
        }
    });
    let bg_joined = bg.is_some_and(|h| h.join());
    let async_ok = async_ev.path == async_file && bg_joined;

    sleep_ms(15);
    drain_queued_events(&mut watcher);
    let cts = CancellationTokenSource::new();
    let token = cts.token();
    let cancel_start = dotrs_pal::now_micros();
    cts.cancel_after_ms(30);
    let cancel_res = block_on(watcher.next_event_with_token_async(&token));
    let cancel_elapsed = dotrs_pal::now_micros().saturating_sub(cancel_start);
    let cancel_ok = cancel_res.err().map(|e| e.kind()) == Some(IoErrorKind::OperationCanceled)
        && cancel_elapsed < 1_000_000;

    watcher.close();
    let closed_ok = watcher.next_event().err().map(|e| e.kind()) == Some(IoErrorKind::OperationCanceled);

    check(
        missing_err == Some(IoErrorKind::NotFound)
            && initial_none
            && created_ok
            && modified_ok
            && renamed_ok
            && removed_ok
            && async_ok
            && cancel_ok
            && closed_ok,
        "FileSystemWatcher (再帰作成・更新・リネーム・削除・非同期・CancellationToken中断・close)",
    );
}

pub(super) fn run() {
    test_polling_watcher_immediate_and_cancel();
    test_polling_watcher_settle_time();
    test_file_system_watcher_native_and_cancel();
}
