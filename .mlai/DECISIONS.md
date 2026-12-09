# Decisions

## 2026-12-09 — `propagate` stays on for huge Hermes functions
- `HermesBundle::decompile` (hermes.rs) keeps `propagate: true` at every function size. Gating it off would cut `decompile(global)` from ~9 s to ~2 s, but propagate is the pass that replaces register-copy chains with real values/expressions, and the functions it would be disabled for are exactly the hardest ones to read raw. The app is an inspection tool, so output quality wins over wait time on a background dispatcher.
- No middle knob exists: `hbc-decomp`'s `PropagationConfig::max_iterations` is used as `PropagationConfig::default()` inside its own pipeline (`pipeline/ir_gen.rs`), not reachable through `DecompileOptionsV2`. Fixing the large-function blowup properly means patching the pinned upstream rev (ad4c924), which is a separate decision.
- Measured on the user's 14.7 MB RN bundle (release build): sub-4 KB functions 0.65 ms each with all passes on, so the per-tap cost is the bundle re-parse that the per-bundle `Decompiler` cache (dfc8a96) removed; only `global`-sized functions take seconds, all in propagate.
