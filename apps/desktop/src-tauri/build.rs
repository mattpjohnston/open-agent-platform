fn main() {
    let attributes =
        tauri_build::Attributes::new().app_manifest(tauri_build::AppManifest::new().commands(&[
            "oap_runtime_info",
            "oap_set_attention_count",
            "oap_set_active_runs",
            "oap_notify",
            "oap_set_remote_host",
            "oap_get_remote_host",
            "oap_confirm_quit",
        ]));
    if let Err(err) = tauri_build::try_build(attributes) {
        eprintln!("tauri-build failed: {err}");
        std::process::exit(1);
    }
}
