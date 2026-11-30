//! Project attribution: a request names, in [`PROJECT_HEADER`], one of its
//! caller's Teams as the project it is for, and its usage, caps and budgets
//! then count that Team only rather than every Team of the caller's. An IDE
//! Surface turns it on (`project_attribution`, see
//! `docs/USAGE_LIMITS_AND_ATTRIBUTION.md#project-attribution`).

use axum::http::HeaderMap;

use crate::teams::types::Team;

/// The request header that names a project.
pub const PROJECT_HEADER: &str = "x-agent-stream-project";

/// The longest project name read, in characters; a longer value is refused
/// rather than cut.
pub const MAX_PROJECT_LEN: usize = 256;

/// The machine code of a request refused because the project it names is
/// not one of the caller's Teams.
pub const PROJECT_NOT_PERMITTED: &str = "project_not_permitted";

/// Why a project header cannot be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvalidProject {
    /// Not visible ASCII text.
    NotText,
    /// Longer than [`MAX_PROJECT_LEN`].
    TooLong,
}

/// The project `headers` name, trimmed, or `None` when the header is absent or
/// blank.
pub fn requested_project(headers: &HeaderMap) -> Result<Option<String>, InvalidProject> {
    let Some(value) = headers.get(PROJECT_HEADER) else {
        return Ok(None);
    };
    let value = value
        .to_str()
        .map_err(|_| InvalidProject::NotText)?
        .trim();
    if value.is_empty() {
        return Ok(None);
    }
    if value.chars().count() > MAX_PROJECT_LEN {
        return Err(InvalidProject::TooLong);
    }
    Ok(Some(value.to_string()))
}

/// Why a project names none of a caller's Teams.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProjectRefusal {
    /// No Team of the caller's has that id or name.
    NotATeam,
    /// More than one Team of the caller's has that name.
    Ambiguous,
}

impl ProjectRefusal {
    /// The reason a caller is told. It names only the caller's own Teams, so
    /// it never says whether a Team the caller is not in exists.
    pub fn reason(
        self,
        project: &str,
    ) -> String {
        match self {
            Self::NotATeam => format!("project '{project}' is not one of your Teams"),
            Self::Ambiguous => format!("project '{project}' names more than one of your Teams; name it by its id"),
        }
    }
}

/// The one Team of `teams`, the caller's enabled Teams, that `project` names:
/// the Team with that id, else the only Team with that name, ignoring case.
pub fn project_team(
    teams: &[Team],
    project: &str,
) -> Result<Team, ProjectRefusal> {
    if let Some(team) = teams
        .iter()
        .find(|team| team.id == project)
    {
        return Ok(team.clone());
    }
    let project = project.to_lowercase();
    let mut named = teams.iter().filter(|team| {
        team.name
            .trim()
            .to_lowercase()
            == project
    });
    match (named.next(), named.next()) {
        (Some(team), None) => Ok(team.clone()),
        (Some(_), Some(_)) => Err(ProjectRefusal::Ambiguous),
        (None, _) => Err(ProjectRefusal::NotATeam),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entity_status::EntityStatus;
    use axum::http::HeaderValue;

    fn team(
        id: &str,
        name: &str,
    ) -> Team {
        Team {
            id: id.to_string(),
            name: name.to_string(),
            description: None,
            status: EntityStatus::Enabled,
            system: false,
            tenant_id: None,
            test_fixture: false,
            monthly_budget_usd: None,
            monthly_token_cap: None,
            members: Vec::new(),
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        }
    }

    fn header(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(PROJECT_HEADER, HeaderValue::from_str(value).expect("a header value"));
        headers
    }

    #[test]
    fn a_project_is_read_trimmed_and_a_blank_one_is_none() {
        assert_eq!(requested_project(&header("  payments  ")), Ok(Some("payments".to_string())));
        assert_eq!(requested_project(&header("   ")), Ok(None));
        assert_eq!(requested_project(&HeaderMap::new()), Ok(None));
    }

    #[test]
    fn a_project_too_long_or_not_text_is_refused() {
        assert_eq!(requested_project(&header(&"p".repeat(MAX_PROJECT_LEN))).map(|p| p.map(|p| p.len())), Ok(Some(256)));
        assert_eq!(requested_project(&header(&"p".repeat(MAX_PROJECT_LEN + 1))), Err(InvalidProject::TooLong));

        let mut headers = HeaderMap::new();
        headers.insert(PROJECT_HEADER, HeaderValue::from_bytes(b"caf\xe9").expect("an opaque header value"));
        assert_eq!(requested_project(&headers), Err(InvalidProject::NotText));
    }

    #[test]
    fn a_project_names_a_team_by_id_or_by_its_name_ignoring_case() {
        let teams = [team("t-1", "Payments"), team("t-2", "Search")];
        assert_eq!(project_team(&teams, "t-2").map(|t| t.id), Ok("t-2".to_string()));
        assert_eq!(project_team(&teams, "payments").map(|t| t.id), Ok("t-1".to_string()));
        assert_eq!(project_team(&teams, "SEARCH").map(|t| t.id), Ok("t-2".to_string()));
    }

    #[test]
    fn a_project_outside_the_callers_teams_or_ambiguous_is_refused() {
        let teams = [team("t-1", "Payments"), team("t-2", "payments"), team("t-3", "Search")];
        assert_eq!(project_team(&teams, "billing"), Err(ProjectRefusal::NotATeam));
        assert_eq!(project_team(&teams, "Payments"), Err(ProjectRefusal::Ambiguous));
        assert_eq!(project_team(&teams, "t-2").map(|t| t.id), Ok("t-2".to_string()), "an id is never ambiguous");
        assert_eq!(project_team(&[], "t-1"), Err(ProjectRefusal::NotATeam));
        assert!(
            ProjectRefusal::NotATeam
                .reason("billing")
                .contains("not one of your Teams")
        );
    }
}
