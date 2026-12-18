# FlashLock test matrix

## Platform notes

Run python -m pytest -q -rs for current results. Native link tests depend
on filesystem permissions. test_regressions.py checks renamed data,
hard links and metadata protection. test_frontend.py covers the reset dialog. The macOS figures below predate these changes.

The macOS run on Python 3.14.7 passed 176 pytest cases, including parameterized cases. The breakdown was 60 backend, 11 password-change, 50 CLI and 55 frontend cases. Run `python -m pytest -q` from the source directory to repeat it. To run one row, use the test file and name, for example `python -m pytest -v tests/test_backend.py::test_wrong_password_rejected`.

Each row names example tests and the result they check. “Via” identifies a helper exercised through its caller. An alternate result such as hiding a password is a normal branch. Rows without a separate failure contract say so explicitly.

## Backend

The tests are in [test_backend.py](../tests/test_backend.py), [test_password_change.py](../tests/test_password_change.py) and, for directory selection, [test_cli.py](../tests/test_cli.py).

| Function | Expected behavior | Failure, boundary or alternate behavior |
|---|---|---|
| `app_dir` | `test_app_dir_points_to_module_directory` checks the source directory. | `test_app_dir_frozen_macos` and `test_app_dir_frozen_windows` check packaged path layouts with simulated executable paths. |
| `_is_protected_directory` | Via traversal and path selection, `test_packaged_app_protects_runtime_and_checkout` checks the bundled runtime and a separate source checkout. | The same test allows a user folder named `_internal`. |
| `resolve_working_directory` | Via CLI, `test_directory_option_keeps_files_and_metadata_in_selected_folder` uses a relative path containing a space. | Via CLI, `test_directory_option_rejects_unusable_path` checks a missing path and a regular file. `test_working_directory_refuses_project_configuration` checks project-directory protection. |
| `use_working_directory` | `test_directory_option_keeps_files_and_metadata_in_selected_folder` verifies that the default is restored after each operation. | `test_working_directory_restored_after_exception` checks restoration of both nested and outer contexts. |
| `get_salt` | `test_get_salt_creates_and_reuses` checks that the salt persists. | `test_get_salt_reports_missing_parent` expects a filesystem exception. |
| `derive_key` | `test_derive_key_deterministic` repeats the derivation. | `test_derive_key_differs_by_password` and `test_derive_key_differs_by_salt` vary one input at a time. |
| `fernet_key` | `test_crypto_helpers_have_expected_format` compares the result to URL-safe Base64. | The helper takes raw key bytes and has no separate application error contract. |
| `make_marker` | `test_crypto_helpers_have_expected_format` checks the digest length. | Via marker verification, `test_marker_round_trip` rejects a different derived key. |
| `write_marker` | `test_write_marker_replaces_marker_contents` verifies the replacement bytes. | `test_write_marker_reports_missing_parent` expects a filesystem exception. |
| `check_marker` | `test_marker_round_trip` accepts the matching key. | The same test rejects a different key. `test_check_marker_without_marker_is_false` checks absence. |
| `has_marker` | `test_has_marker` finds a marker after encryption. | The same test reports false before the marker exists. |
| `secure_delete` | `test_secure_delete_removes_file` verifies removal. `test_secure_delete_removes_symlink_without_touching_target` checks that the link target survives. | `test_secure_delete_reports_missing_file` checks the removal error. These tests inspect filesystem entries only. |
| `make_payload` | `test_make_payload_captures_regular_file_metadata` checks bytes, mode and timestamps. | `test_make_payload_captures_symlink_target` handles a dangling link. `test_make_payload_reports_missing_file` checks a missing source. |
| `restore_payload` | `test_restore_payload_regular_file` and `test_restore_payload_symlink` check the restored entries. | Via decryption, `test_decrypt_uses_next_available_filename` checks that the original and the first numbered copy survive. |
| `_restore_payload_at_path` | Via restoration, `test_restore_payload_fallback_is_retryable` exercises the fallback when a hard link is unavailable. | `test_restore_payload_cleans_partial_fallback_file` checks that a failed fallback write leaves no partial destination. |
| `_windows_hidden_or_system` | `test_windows_attribute_filter` recognizes hidden and system bits independently. | The same test passes zero attribute bits and expects false. It simulates the OS attributes. |
| `is_hidden_entry` | `test_is_hidden_entry_dot_names` checks hidden and visible names. | `test_is_hidden_entry_uses_windows_attributes` checks that the platform selects the applicable rule. |
| `visible_directory` | `test_visible_directory_excludes_app_bundles` accepts an ordinary directory. | The same test excludes an app bundle. `test_encrypt_keeps_project_files_and_encrypts_sample_data` distinguishes project docs from user docs. |
| `raise_walk_error` | This callback always raises. | `test_raise_walk_error_raises_original_error` checks the exception type and message. |
| `decode_directory_name` | Via decryption, `test_nested_and_empty_folders_round_trip` restores the original names. | `test_decode_directory_name_handles_foreign_and_invalid_names` checks a foreign token and an invalid path component. |
| `encrypt_folder` | Via encryption, `test_nested_and_empty_folders_round_trip` covers nested, empty and already-encrypted directories. | `test_folder_operations_propagate_walk_errors` checks traversal failure. |
| `decrypt_folder` | Via decryption, `test_nested_and_empty_folders_round_trip` verifies restored names and file bytes. | `test_folder_operations_propagate_walk_errors` checks traversal failure. `test_foreign_enc_skipped` preserves an unrelated file. |
| `encrypt` | `test_round_trip_file` checks the reported count and removal of the plaintext name. | `test_wrong_password_rejected` and `test_encrypt_decrypt_report_errors` cover password rejection and a scan failure. |
| `decrypt` | `test_round_trip_file` checks the recovered bytes and count. | `test_decrypt_reports_corrupted_payload_and_preserves_input` checks that failed decryption preserves ciphertext. |
| `has_encrypted_files` | `test_has_encrypted_files` checks an empty directory and an encrypted file. | `test_has_encrypted_files_with_key_ignores_foreign_enc` checks the optional key filter. |
| `_has_files_encrypted_with_key` | Via password management, `test_encrypted_files_block_change` finds an encrypted file and `test_reset_blocked_while_only_empty_folder_is_encrypted` finds an encrypted directory. | `test_foreign_enc_file_does_not_block_change` verifies that a foreign file is ignored. |
| `change_password` | `test_change_then_encrypt_and_decrypt` checks the new password, existing salt and file contents. | `test_rejected_change_preserves_metadata` and `test_replace_failure_preserves_old_password` check validation and write failure. |
| `reset_password` | `test_reset_after_decrypt` verifies that both metadata files disappear. | `test_reset_rejects_wrong_password_and_preserves_metadata` and `test_reset_blocked_while_encrypted` check rejection. |

## Command-line interface

The tests are in [test_cli.py](../tests/test_cli.py). The round-trip and selected-directory tests use the real backend in a temporary directory.

| Function | Expected behavior | Failure, boundary or alternate behavior |
|---|---|---|
| `open_frontend` | `test_open_frontend_runs_mainloop` checks window creation and entry into the event loop using a stand-in. `test_finder_launch_uses_selected_folder` checks the selected folder and cancellation. | `test_open_frontend_reports_import_error` and `test_open_frontend_reports_window_startup_error` check the diagnostic and exit code. |
| `interactive_menu` | `test_interactive_menu_routes_commands` checks all five CLI choices and exit. `test_interactive_menu_opens_frontend` checks the GUI choice. | The routing test also checks an unknown choice and a failed operation. `test_interactive_menu_exits_on_interrupt` covers EOF and Ctrl+C. |
| `password` | `test_password_returns_input` checks the value read with getpass. | `test_password_cancelled` checks cancellation and exit code 130. |
| `run` | `test_run_calls_backend` checks the success message and exit code 0. | The same test checks domain errors. `test_run_reports_backend_filesystem_error` checks stderr and exit code 1. |
| `_run` | Via `run`, `test_run_calls_backend` checks the four modifying commands and `test_run_status` checks status output. | `test_run_rejects_invalid_input` checks rejection before the backend call. `test_reset_confirmation_interrupt_is_reported` covers an interrupted confirmation. |
| `add_directory_argument` | Via the parser, `test_directory_option_keeps_files_and_metadata_in_selected_folder` uses the registered option before the command. | `test_directory_option_requires_value` checks a missing argument before and after the command. |
| `main` | `test_main_without_arguments_opens_menu` checks the default entry point. `test_cli_encrypt_and_decrypt_round_trip` exercises both operations. | `test_main_handles_help_and_unknown_command` checks help and usage errors. `test_directory_option_rejects_unusable_path` checks invalid directories. |

## Graphical interface

The tests in [test_frontend.py](../tests/test_frontend.py) drive callbacks with stand-ins for Tk widgets, dialogs and the backend. A separate Windows run on Python 3.10 opened a native Tk window from source and verified a binary file round trip with the packaged CLI. Keyboard focus and interactive desktop use still require a manual check. [Windows compatibility run](https://github.com/ID-Endtity/FLaSHLoCK/actions/runs/50328889684)

| Function | Expected behavior | Failure, boundary or alternate behavior |
|---|---|---|
| `App.__init__` | `test_init_sets_window_and_working_directory` checks the initial title, size and folder label. | Window construction has no separate error handling in the constructor. |
| `App.menu` | `test_main_buttons_route_actions` invokes the action buttons. | `test_exit_button_closes_root` checks the exit action. |
| `App.encr` | `test_encr_selects_password_check_or_setup` checks both first-time setup and an existing password. | `test_encr_reports_filesystem_error` checks the dialog on failure. |
| `App.set_pwd` | `test_set_pwd_masks_inputs_and_submit_reads_values` checks the masked fields and submitted values. | `test_set_pwd_visibility_checkboxes` checks each field. Password rejection belongs to the submit callback below. |
| `App.show_password` | `test_show_password` checks revealing the entry. | The same test checks masking it again. |
| `App.show_result` | `test_show_result_selects_correct_dialog` checks the success dialog. | The same test checks the error dialog and that only one dialog appears. |
| `App.check` | `test_check_masks_password_and_routes_submit` checks both operation modes. | `test_check_does_not_open_dialog_when_marker_unavailable` checks absent metadata and a filesystem error. |
| `App.submit_set_pwd` | `test_submit_set_pwd_shows_backend_result` checks encryption and result display. | `test_submit_set_pwd_rejects_short_password` and `test_submit_set_pwd_rejects_mismatch` check that encryption never starts. |
| `App.verify_pwd` | `test_verify_pwd_routes_operation_and_handles_result` checks both encrypt and decrypt. | The same test verifies feedback for a rejected password and an OS error. |
| `App.password_menu` | `test_password_menu_routes_change_reset_and_cancel` drives all three actions. | `test_password_menu_requires_existing_password` checks missing metadata. |
| `App.change_pwd` | `test_change_pwd_creates_masked_modal_form_and_cancel` checks the dialog and cancel action. | `test_change_checks_files_after_password_entry` checks that key validation is deferred to submission. |
| `App.change_pwd.submit` | `test_change_pwd_success_clears_fields_and_closes_window` submits via button and Enter. | `test_change_pwd_mismatch_keeps_values_and_does_not_call_backend` and `test_change_pwd_backend_rejection_keeps_form_open` check validation on both sides. |
| `App.reset_pwd` | `test_reset_pwd_passes_current_password_and_handles_result` checks the password and success feedback. | The same test checks rejection. `test_reset_pwd_cancel_confirmation` and `test_reset_pwd_handles_filesystem_failure` cover cancellation and I/O failure. |
| `main` | `test_main_constructs_app_and_starts_event_loop` and `test_script_entrypoint_starts_mocked_window` check startup. | The standalone entry point has no separate error handler. Startup errors from the CLI are tested under `open_frontend`. |
