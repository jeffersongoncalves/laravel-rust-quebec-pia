use laravel::config::Env;
use laravel::testing::prelude::*;
use laravel_rust_quebec::{DataCategory, Field, ModelSpec, QuebecField, QuebecServiceProvider};
use laravel_rust_quebec_governance::{Activity, Place, QuebecGovernanceServiceProvider, register};
use laravel_rust_quebec_pia::{
    AssessmentType, Content, QuebecPiaServiceProvider, Risk, RiskLevel, Threat, approve,
    candidates, draft, due_for_review, export, revise,
};

fn app() -> Application {
    Application::configure()
        .replace_env(Env::from_iter([
            ("APP_ENV", "testing"),
            (
                "APP_KEY",
                "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            ),
            ("DB_CONNECTION", "primary"),
            ("DATABASE_URL", "sqlite::memory:"),
            ("QUEBEC_PIA_REVIEW_EVERY", "-1 day"),
        ]))
        .with_providers(|providers| {
            providers.add(
                QuebecServiceProvider::new()
                    .model(
                        ModelSpec::new("Patient", "patients")
                            .field(Field::new("diagnosis").category(DataCategory::Sensitive)),
                    )
                    .model(
                        ModelSpec::new("Visitor", "visitors")
                            .field(Field::new("location").profiling())
                            .field(Field::new("email").outside_quebec()),
                    ),
            );
            providers.add(QuebecGovernanceServiceProvider::new());
            providers.add(QuebecPiaServiceProvider);
        })
        .refresh_database()
        .create()
}

#[test]
fn scores_risks() {
    assert_eq!(RiskLevel::score(1, 2).unwrap(), RiskLevel::Low);
    assert_eq!(RiskLevel::score(3, 1).unwrap(), RiskLevel::Medium);
    assert_eq!(RiskLevel::score(2, 3).unwrap(), RiskLevel::High);
    assert!(RiskLevel::score(4, 1).is_err());
}

#[tokio::test]
async fn assessment_lifecycle_and_candidates() {
    app()
        .scope(async || {
            let care = register(Activity {
                name: "Patient care".into(),
                purpose: "Treat patients".into(),
                models: vec!["Patient".into()],
                ..Activity::default()
            })
            .await?;
            let analytics = register(Activity {
                name: "Analytics".into(),
                purpose: "Measure visits".into(),
                models: vec!["Visitor".into()],
                ..Activity::default()
            })
            .await?;
            register(Activity {
                name: "Payroll".into(),
                purpose: "Pay staff".into(),
                outside_quebec: vec![Place {
                    place: "Ontario".into(),
                    pia: false,
                }],
                ..Activity::default()
            })
            .await?;
            register(Activity {
                name: "Billing".into(),
                purpose: "Invoices".into(),
                ..Activity::default()
            })
            .await?;

            let names = |found: Vec<laravel_rust_quebec_pia::Candidate>| {
                found
                    .into_iter()
                    .map(|c| (c.activity.name, c.reasons))
                    .collect::<Vec<_>>()
            };
            assert_eq!(
                names(candidates().await?),
                [
                    ("Analytics".into(), vec!["profiling", "outside_quebec"]),
                    ("Patient care".into(), vec!["sensitive"]),
                    ("Payroll".into(), vec!["outside_quebec"]),
                ]
            );

            let content = Content {
                title: "Patient records".into(),
                processing_activity_id: Some(care.id),
                ..Content::default()
            };
            let mut pia = draft(content.clone()).await?;
            assert_eq!(pia.r#type, AssessmentType::Project, "default type");
            assert!(approve(&mut pia, "Bia").await.is_err(), "no risks yet");
            assert!(
                draft(Content {
                    risks: vec![Risk::new("x", 0, 1)],
                    ..content.clone()
                })
                .await
                .is_err()
            );

            let risks = vec![
                Risk::new("Leak of diagnoses", 2, 3)
                    .threat(Threat::DataDisclosure)
                    .mitigated("Encryption at rest", 1, 3),
            ];
            revise(
                &mut pia,
                Content {
                    risks: risks.clone(),
                    ..content.clone()
                },
            )
            .await?;
            assert_eq!(pia.highest_risk(false)?, Some(RiskLevel::High));
            assert_eq!(pia.highest_risk(true)?, Some(RiskLevel::Medium));
            assert!(pia.allows_communication(), "projects never block");

            approve(&mut pia, "Bia").await?;
            assert!(pia.is_approved());
            assert_eq!(due_for_review().await?.len(), 1, "interval of -1 day");

            let json = export(&pia).await?;
            assert_eq!(json["type"], "project");
            assert_eq!(json["processing_activity"], "Patient care");
            assert_eq!(json["risks"][0]["threat"], "data_disclosure");
            assert_eq!(json["risks"][0]["level"], "high");
            assert_eq!(json["highest_residual_risk"], "medium");

            revise(
                &mut pia,
                Content {
                    risks: risks.clone(),
                    person_in_charge_opinion: Some("Ok".into()),
                    ..content
                },
            )
            .await?;
            assert!(!pia.is_approved(), "edits send it back to draft");
            assert!(pia.approved_by.is_none());

            // A project assessment does not cover the transfer outside Quebec.
            let outside = Content {
                title: "Analytics in the US".into(),
                kind: AssessmentType::OutsideQuebec,
                processing_activity_id: Some(analytics.id),
                risks: risks.clone(),
                ..Content::default()
            };
            let mut transfer = draft(outside.clone()).await?;
            assert!(!transfer.allows_communication());
            assert!(
                approve(&mut transfer, "Bia").await.is_err(),
                "destination and adequate protection first"
            );
            revise(
                &mut transfer,
                Content {
                    destination: Some("United States".into()),
                    adequate_protection: Some(true),
                    ..outside
                },
            )
            .await?;
            approve(&mut transfer, "Bia").await?;
            assert!(transfer.allows_communication());
            assert_eq!(
                names(candidates().await?),
                [
                    ("Analytics".into(), vec!["profiling"]),
                    ("Payroll".into(), vec!["outside_quebec"]),
                ]
            );
            Ok::<(), laravel::Error>(())
        })
        .await
        .unwrap();
}
