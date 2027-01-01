# Verdict samples

Saved scan data of typical files and the verdict each must get. `cargo test` checks that the built-in
rules judge all of them correctly, and that an AI that calls everything clean cannot clear the malware.

These files are **modelled by hand**. Detection counts follow real scans, but they hold no real file,
name or hash. They show that the rules behave as intended. They are not a measured detection rate.

- `about`: what the sample stands for
- `accept`: every verdict that counts as correct
- `local`, `bundle`: same format as `local_static` and `multi_scanner` in a saved `vt_full_report.json`

To add a real case, copy those two parts from a report and **remove names, paths and addresses first**.

The same samples can be judged by a real AI. This uses your API quota, so it never runs by itself:

```powershell
$env:CRACKORTRAP_EVAL_KEY = "your key"
cargo test --no-default-features --features gui --bin crackortrap -- --ignored --nocapture live_ai
```
