![Laravel Rust Quebec PIA](banners/laravel-rust-quebec-pia.png)

# Laravel Rust Quebec PIA

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-rust-quebec-pia?style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-quebec-pia/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-rust-quebec-pia/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-quebec-pia/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-rust-quebec-pia?style=flat-square)](LICENSE.md)

Privacy impact assessments under Quebec Law 25 (évaluation des facteurs relatifs à la vie privée, EFVP) for [Laravel for Rust](https://laravel.com/rust): a project assessment (s. 3.3), one before communicating personal information outside Quebec (s. 17) or for research (s. 21). Score each risk (likelihood x impact, 1 to 3, LINDDUN threats) before and after the measures, record the opinion of the person in charge, conclude on adequate protection outside Quebec, approve the assessment and review it periodically. `candidates()` lists the [laravel-rust-quebec-governance](https://github.com/jeffersongoncalves/laravel-rust-quebec-governance) processing activities that likely still need one.

Rust port of [jeffersongoncalves/laravel-quebec-pia](https://github.com/jeffersongoncalves/laravel-quebec-pia).

> Laravel for Rust is in beta (0.x). This crate follows it and may break with it until 1.0.
>
> This crate gives you tooling. It does not make you compliant on its own. Your assessments need legal review.

## Installation

```toml
[dependencies]
laravel-rust-quebec = { git = "https://github.com/jeffersongoncalves/laravel-rust-quebec" }
laravel-rust-quebec-governance = { git = "https://github.com/jeffersongoncalves/laravel-rust-quebec-governance" }
laravel-rust-quebec-pia = { git = "https://github.com/jeffersongoncalves/laravel-rust-quebec-pia" }
```

```rust
use laravel_rust_quebec_pia::QuebecPiaServiceProvider;

providers.add(QuebecServiceProvider::new().model(/* your ModelSpecs */));
providers.add(QuebecGovernanceServiceProvider::new());
providers.add(QuebecPiaServiceProvider); // migration + quebec:pia
```

| Env | Default | |
|---|---|---|
| `QUEBEC_PIA_REVIEW_EVERY` | `1 year` | Next review after approval (any span: `6 months`, `P1Y`) |

## Usage

```rust
use laravel_rust_quebec_pia::{self as pia, AssessmentType, Content, Risk, Threat};

let mut assessment = pia::draft(Content {
    title: "Analytics in the US".into(),
    kind: AssessmentType::OutsideQuebec,           // Project (default), OutsideQuebec, Research
    processing_activity_id: Some(activity.id),
    necessity: Some("Needed to measure visits".into()),
    risks: vec![
        Risk::new("Access by foreign authorities", 2, 3)
            .threat(Threat::DataDisclosure)
            .mitigated("Encryption, contractual clauses", 1, 3),
    ],
    destination: Some("United States".into()),
    legal_framework: Some("State laws, no federal law".into()),
    adequate_protection: Some(true),
    ..Content::default()
}).await?;

assessment.highest_risk(true)?;        // Some(RiskLevel::Medium), after the measures
pia::approve(&mut assessment, "Bia").await?;
assessment.allows_communication();     // true: approved with adequate protection (s. 17)

pia::revise(&mut assessment, content).await?; // back to draft: approve again
pia::due_for_review().await?;
pia::candidates().await?;              // [Candidate { activity, reasons: ["profiling", ...] }]
pia::export(&assessment).await?;       // JSON with levels and allows_communication
```

Approving needs at least one risk; outside Quebec it also needs the destination and a conclusion on adequate protection. Candidate reasons: `sensitive` (s. 12) and `profiling` (s. 8.1) when the activity has no project assessment, `outside_quebec` when it has no outside-Quebec assessment and declares a place outside Quebec or processes a column declared `.outside_quebec()`.

```bash
your-app quebec:pia          # assessments, then activities that may need one
your-app quebec:pia --json
```

## Errors

`draft`, `revise`, `approve`, `due_for_review`, `candidates` and `export` return `laravel::Result`: a likelihood or impact outside 1..=3, a refused approval, or a query error. Differences from the PHP package: edits go through `revise` (which always sends the assessment back to draft) instead of a model event, the type is `kind` on `Content` (`r#type` on the model), and the table name is fixed.

## Testing

```bash
cargo test
```

On Windows, run the database tests in Docker (`rust:1`); SQLite paths on `D:\` trip the test database.

## License

The MIT License (MIT). See [LICENSE](LICENSE.md).
