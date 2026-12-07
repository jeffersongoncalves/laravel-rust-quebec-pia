//! Quebec Law 25 privacy impact assessments (évaluation des facteurs relatifs à la vie privée,
//! EFVP) for Laravel for Rust: a project assessment (s. 3.3), one before communicating personal
//! information outside Quebec (s. 17) or for research (s. 21). Score its risks (likelihood x
//! impact, 1 to 3, LINDDUN threats) before and after the measures, record the person in charge's
//! opinion, conclude on adequate protection outside Quebec, approve it and review it periodically.
//! [`candidates`] lists the processing activities that likely need one.

use laravel::config::{Config, Env};
use laravel::console::clap;
use laravel::container::Registrar;
use laravel::db::{Json, col};
use laravel::foundation::ServiceProvider;
use laravel::model::{create, model, update};
use laravel::prelude::*;
use laravel::time::{Span, Timestamp, tz::TimeZone};
use laravel_rust_quebec::DataCategory;
use laravel_rust_quebec_governance::ProcessingActivity;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const DRAFT: &str = "draft";
pub const APPROVED: &str = "approved";

/// What the assessment is for.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, Enum)]
#[serde(rename_all = "snake_case")]
pub enum AssessmentType {
    /// A project to acquire, develop or overhaul an information system or electronic service
    /// delivery involving personal information (s. 3.3). Consult the person in charge from the
    /// outset.
    #[default]
    Project,
    /// Before communicating personal information outside Quebec (s. 17): its sensitivity, the
    /// purposes, the protection measures, including contractual ones, and the legal framework of
    /// the destination.
    OutsideQuebec,
    /// Communication for study, research or statistics without consent (s. 21).
    Research,
}

impl AssessmentType {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Project => "project",
            Self::OutsideQuebec => "outside_quebec",
            Self::Research => "research",
        }
    }
}

/// LINDDUN privacy threat categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Threat {
    Linking,
    Identifying,
    NonRepudiation,
    Detecting,
    DataDisclosure,
    Unawareness,
    NonCompliance,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    Low,
    Medium,
    High,
}

impl RiskLevel {
    /// likelihood x impact: 6 or more is high, 3 or more medium, else low.
    ///
    /// # Errors
    ///
    /// When either is outside 1..=3.
    pub fn score(likelihood: u8, impact: u8) -> laravel::Result<Self> {
        if !(1..=3).contains(&likelihood) || !(1..=3).contains(&impact) {
            return Err(laravel::Error::msg(format!(
                "Likelihood and impact go from 1 to 3, got {likelihood} x {impact}."
            )));
        }
        Ok(match likelihood * impact {
            6.. => Self::High,
            3.. => Self::Medium,
            _ => Self::Low,
        })
    }
}

/// A risk as stored. The residual values (after the measures) default to the initial ones.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Risk {
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threat: Option<Threat>,
    pub likelihood: u8,
    pub impact: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub measures: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub residual_likelihood: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub residual_impact: Option<u8>,
}

impl Risk {
    #[must_use]
    pub fn new(title: impl Into<String>, likelihood: u8, impact: u8) -> Self {
        Self {
            title: title.into(),
            threat: None,
            likelihood,
            impact,
            measures: None,
            residual_likelihood: None,
            residual_impact: None,
        }
    }

    #[must_use]
    pub fn threat(mut self, threat: Threat) -> Self {
        self.threat = Some(threat);
        self
    }

    /// The measures taken and the likelihood and impact left after them.
    #[must_use]
    pub fn mitigated(mut self, measures: impl Into<String>, likelihood: u8, impact: u8) -> Self {
        self.measures = Some(measures.into());
        self.residual_likelihood = Some(likelihood);
        self.residual_impact = Some(impact);
        self
    }

    /// # Errors
    ///
    /// When a likelihood or impact is outside 1..=3.
    pub fn level(&self) -> laravel::Result<RiskLevel> {
        RiskLevel::score(self.likelihood, self.impact)
    }

    /// # Errors
    ///
    /// When a likelihood or impact is outside 1..=3.
    pub fn residual_level(&self) -> laravel::Result<RiskLevel> {
        RiskLevel::score(
            self.residual_likelihood.unwrap_or(self.likelihood),
            self.residual_impact.unwrap_or(self.impact),
        )
    }
}

/// What an assessment says. Changing it after approval sends it back to draft.
#[derive(Debug, Clone, Default)]
pub struct Content {
    pub title: String,
    pub kind: AssessmentType,
    pub processing_activity_id: Option<i64>,
    /// The processing and the information it collects.
    pub description: Option<String>,
    /// Necessity and proportionality.
    pub necessity: Option<String>,
    pub risks: Vec<Risk>,
    /// Consulted from the outset of the project (s. 3.3).
    pub person_in_charge_opinion: Option<String>,
    /// Outside Quebec: the province or country (s. 17).
    pub destination: Option<String>,
    /// Outside Quebec: the legal framework of the destination and its privacy principles (s. 17).
    pub legal_framework: Option<String>,
    /// Outside Quebec: the information would receive adequate protection (s. 17).
    pub adequate_protection: Option<bool>,
    /// Project: the system can communicate computerized information in a structured, commonly
    /// used format (s. 3.3).
    pub portability: Option<bool>,
}

/// Privacy impact assessment, proportionate to the sensitivity, purpose, quantity, distribution
/// and medium of the information (ss. 3.3 and 17).
#[model(table = "quebec_impact_assessments")]
pub struct ImpactAssessment {
    pub id: i64,
    pub title: String,
    pub r#type: AssessmentType,
    pub processing_activity_id: Option<i64>,
    pub description: Option<String>,
    pub necessity: Option<String>,
    pub risks: Option<Json<Vec<Risk>>>,
    pub person_in_charge_opinion: Option<String>,
    pub destination: Option<String>,
    pub legal_framework: Option<String>,
    pub adequate_protection: Option<bool>,
    pub portability: Option<bool>,
    /// [`DRAFT`] or [`APPROVED`].
    pub status: String,
    pub approved_at: Option<Timestamp>,
    pub approved_by: Option<String>,
    pub next_review_at: Option<Timestamp>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl ImpactAssessment {
    #[must_use]
    pub fn risk_list(&self) -> &[Risk] {
        self.risks.as_ref().map_or(&[], |risks| risks.0.as_slice())
    }

    /// The highest risk level, after the measures (`residual`) or before. `None` without risks.
    ///
    /// # Errors
    ///
    /// When a stored likelihood or impact is outside 1..=3.
    pub fn highest_risk(&self, residual: bool) -> laravel::Result<Option<RiskLevel>> {
        let mut highest = None;
        for risk in self.risk_list() {
            let level = if residual {
                risk.residual_level()?
            } else {
                risk.level()?
            };
            highest = highest.max(Some(level));
        }
        Ok(highest)
    }

    /// Outside Quebec: communicate only once approved, with adequate protection (s. 17). Other
    /// types never block the communication.
    #[must_use]
    pub fn allows_communication(&self) -> bool {
        self.r#type != AssessmentType::OutsideQuebec
            || (self.is_approved() && self.adequate_protection == Some(true))
    }

    #[must_use]
    pub fn is_approved(&self) -> bool {
        self.status == APPROVED
    }

    #[must_use]
    pub fn is_review_due(&self) -> bool {
        self.is_approved() && self.next_review_at.is_some_and(|at| at < Timestamp::now())
    }
}

/// Package config.
#[derive(Debug, Clone)]
pub struct PiaConfig {
    /// `QUEBEC_PIA_REVIEW_EVERY`, default `1 year` (any span: `6 months`, `P1Y`).
    pub review_every: Span,
}

fn validate(risks: &[Risk]) -> laravel::Result<()> {
    for risk in risks {
        risk.level()?;
        risk.residual_level()?;
    }
    Ok(())
}

/// Start an assessment, as a draft.
///
/// # Errors
///
/// When a risk is scored outside 1..=3, or the insert fails.
pub async fn draft(content: Content) -> laravel::Result<ImpactAssessment> {
    validate(&content.risks)?;
    create!(ImpactAssessment {
        title: content.title,
        r#type: content.kind,
        processing_activity_id: content.processing_activity_id,
        description: content.description,
        necessity: content.necessity,
        risks: Some(Json(content.risks)),
        person_in_charge_opinion: content.person_in_charge_opinion,
        destination: content.destination,
        legal_framework: content.legal_framework,
        adequate_protection: content.adequate_protection,
        portability: content.portability,
        status: DRAFT,
        approved_at: None::<Timestamp>,
        approved_by: None::<String>,
        next_review_at: None::<Timestamp>,
    })
    .await
}

/// Replace the content. An approved assessment goes back to draft: it must be approved again.
///
/// # Errors
///
/// When a risk is scored outside 1..=3, or the update fails.
pub async fn revise(assessment: &mut ImpactAssessment, content: Content) -> laravel::Result<()> {
    validate(&content.risks)?;
    update!(assessment {
        title: content.title,
        r#type: content.kind,
        processing_activity_id: content.processing_activity_id,
        description: content.description,
        necessity: content.necessity,
        risks: Some(Json(content.risks)),
        person_in_charge_opinion: content.person_in_charge_opinion,
        destination: content.destination,
        legal_framework: content.legal_framework,
        adequate_protection: content.adequate_protection,
        portability: content.portability,
        status: DRAFT.to_owned(),
        approved_at: None,
        approved_by: None,
        next_review_at: None,
    })
    .await
}

/// Approve, with the next review after `review_every`.
///
/// # Errors
///
/// Without any assessed risk, outside Quebec without a destination or a conclusion on adequate
/// protection (s. 17), or when the update fails.
pub async fn approve(assessment: &mut ImpactAssessment, by: &str) -> laravel::Result<()> {
    if assessment.risk_list().is_empty() {
        return Err(laravel::Error::msg(format!(
            "Assess at least one risk before approving [{}].",
            assessment.title
        )));
    }
    if assessment.r#type == AssessmentType::OutsideQuebec
        && (assessment
            .destination
            .as_deref()
            .is_none_or(|d| d.trim().is_empty())
            || assessment.adequate_protection.is_none())
    {
        return Err(laravel::Error::msg(format!(
            "Name the destination and conclude on adequate protection before approving [{}] (s. 17).",
            assessment.title
        )));
    }
    let every = laravel::config::config()
        .section::<PiaConfig>()
        .review_every;
    let next = Timestamp::now()
        .to_zoned_datetime(TimeZone::UTC)
        .checked_add(every)?
        .timestamp();
    update!(assessment {
        status: APPROVED.to_owned(),
        approved_at: Some(Timestamp::now()),
        approved_by: Some(by.to_owned()),
        next_review_at: Some(next),
    })
    .await
}

/// Approved assessments past their review date.
///
/// # Errors
///
/// When the query fails.
pub async fn due_for_review() -> laravel::Result<Vec<ImpactAssessment>> {
    ImpactAssessment::query()
        .filter(col("status").eq(APPROVED) & col("next_review_at").lt(Timestamp::now()))
        .order_by(ImpactAssessment::next_review_at.asc())
        .get()
        .await
}

/// A processing activity that likely needs an assessment and has none of the right type:
/// sensitive information (`sensitive`, s. 12) or profiling (`profiling`, s. 8.1) need a project
/// assessment; information communicated outside Quebec, declared on the activity or on a column
/// (`outside_quebec`), needs one before it goes (s. 17).
#[derive(Debug, Clone)]
pub struct Candidate {
    pub activity: ProcessingActivity,
    pub reasons: Vec<&'static str>,
}

/// # Errors
///
/// When a query fails.
pub async fn candidates() -> laravel::Result<Vec<Candidate>> {
    let inventory = laravel_rust_quebec::privacy::inventory();
    let models_where = |key: &str, value: &str| -> Vec<String> {
        inventory
            .iter()
            .filter(|row| row.get(key).map(String::as_str) == Some(value))
            .filter_map(|row| row.get("model").cloned())
            .collect()
    };
    let sensitive = models_where("category", DataCategory::Sensitive.as_str());
    let profiling = models_where("profiling", "true");
    let outside = models_where("outside_quebec", "true");
    let assessed: Vec<(i64, AssessmentType)> = ImpactAssessment::query()
        .get()
        .await?
        .into_iter()
        .filter_map(|a| a.processing_activity_id.map(|id| (id, a.r#type)))
        .collect();
    let activities = ProcessingActivity::query()
        .order_by(ProcessingActivity::name.asc())
        .get()
        .await?;
    Ok(activities
        .into_iter()
        .filter_map(|activity| {
            let has = |kind| assessed.contains(&(activity.id, kind));
            let models = activity
                .models
                .as_ref()
                .map(|m| m.0.clone())
                .unwrap_or_default();
            let any_in = |list: &[String]| models.iter().any(|model| list.contains(model));
            let mut reasons = Vec::new();
            if !has(AssessmentType::Project) {
                if any_in(&sensitive) {
                    reasons.push("sensitive");
                }
                if any_in(&profiling) {
                    reasons.push("profiling");
                }
            }
            let declared = activity
                .outside_quebec
                .as_ref()
                .is_some_and(|places| !places.0.is_empty());
            if !has(AssessmentType::OutsideQuebec) && (declared || any_in(&outside)) {
                reasons.push("outside_quebec");
            }
            (!reasons.is_empty()).then_some(Candidate { activity, reasons })
        })
        .collect())
}

/// The assessment as JSON, each risk with its `level` and `residual_level`.
///
/// # Errors
///
/// When the activity query fails or a risk is scored outside 1..=3.
pub async fn export(assessment: &ImpactAssessment) -> laravel::Result<Value> {
    let activity = match assessment.processing_activity_id {
        Some(id) => ProcessingActivity::find(id)
            .await?
            .map(|activity| activity.name),
        None => None,
    };
    let mut risks = Vec::new();
    for risk in assessment.risk_list() {
        let mut value =
            serde_json::to_value(risk).map_err(|e| laravel::Error::msg(e.to_string()))?;
        value["level"] = json!(risk.level()?);
        value["residual_level"] = json!(risk.residual_level()?);
        risks.push(value);
    }
    Ok(json!({
        "title": assessment.title,
        "type": assessment.r#type.as_str(),
        "processing_activity": activity,
        "description": assessment.description,
        "necessity": assessment.necessity,
        "risks": risks,
        "highest_residual_risk": assessment.highest_risk(true)?,
        "person_in_charge_opinion": assessment.person_in_charge_opinion,
        "destination": assessment.destination,
        "legal_framework": assessment.legal_framework,
        "adequate_protection": assessment.adequate_protection,
        "portability": assessment.portability,
        "allows_communication": assessment.allows_communication(),
        "status": assessment.status,
        "approved_at": assessment.approved_at.map(|at| at.to_string()),
        "approved_by": assessment.approved_by,
        "next_review_at": assessment.next_review_at.map(|at| at.to_string()),
    }))
}

/// `quebec:pia [--json]`: the assessments, then the activities still missing one.
#[derive(clap::Parser)]
#[command(
    name = "quebec:pia",
    about = "List privacy impact assessments (Quebec Law 25, ss. 3.3 and 17) and the processing activities that may still need one"
)]
pub struct PiaCommand {
    /// Output every assessment as JSON.
    #[arg(long)]
    json: bool,
}

#[laravel::console::command]
impl PiaCommand {
    async fn handle(self) -> laravel::Result<()> {
        let assessments = ImpactAssessment::query()
            .order_by(ImpactAssessment::title.asc())
            .get()
            .await?;
        if self.json {
            let mut all = Vec::new();
            for assessment in &assessments {
                all.push(export(assessment).await?);
            }
            println!("{:#}", Value::Array(all));
            return Ok(());
        }
        let level = |level: Option<RiskLevel>| {
            level.map_or_else(|| "-".to_owned(), |l| format!("{l:?}").to_lowercase())
        };
        for assessment in &assessments {
            let due = if assessment.is_review_due() {
                " (review due)"
            } else {
                ""
            };
            let next = assessment
                .next_review_at
                .map(|at| at.to_string())
                .unwrap_or_else(|| "-".into());
            println!(
                "#{} {} | {} | {}{due} | {} risk(s) | highest {} ({} residual) | next review {next}",
                assessment.id,
                assessment.title,
                assessment.r#type.as_str(),
                assessment.status,
                assessment.risk_list().len(),
                level(assessment.highest_risk(false)?),
                level(assessment.highest_risk(true)?),
            );
        }
        let candidates = candidates().await?;
        for candidate in &candidates {
            println!(
                "No assessment for [{}]: {}",
                candidate.activity.name,
                candidate.reasons.join(", ")
            );
        }
        if assessments.is_empty() && candidates.is_empty() {
            println!("No assessments, and no processing activity that obviously needs one.");
        }
        Ok(())
    }
}

/// Registers the `quebec_impact_assessments` migration and `quebec:pia`.
pub struct QuebecPiaServiceProvider;

impl ServiceProvider for QuebecPiaServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        let review_every = env
            .get::<String>("QUEBEC_PIA_REVIEW_EVERY")
            .and_then(|text| text.parse::<Span>().ok())
            .unwrap_or_else(|| Span::new().years(1));
        config.set(PiaConfig { review_every });
    }

    fn register(&self, app: &mut Registrar) {
        app.migrations().add(migrations());
        app.commands().add::<PiaCommand>();
    }
}

laravel::db::migrations!(fn migrations = "database/migrations");
