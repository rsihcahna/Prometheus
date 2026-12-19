# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

import pytest

from prometheus.skills import SkillLoader
from prometheus.target_skills import MAX_AUTO_SKILLS, profile_target, select_target_skills


def _skills():
    return SkillLoader("skills").load_all()


def test_plain_text_and_static_resources_select_no_skill() -> None:
    skills = _skills()
    plain = profile_target("https://app.example.test/app.js", "application/javascript", "console.log('hello');")
    assert plain.features == frozenset()
    assert select_target_skills(plain, skills) == ()

    stylesheet = profile_target("https://app.example.test/site.css", "text/css", "body{color:red}")
    assert select_target_skills(stylesheet, skills) == ()


def test_api_route_and_query_parameter_still_select_only_metadata_safe_skills() -> None:
    skills = _skills()
    profile = profile_target("https://app.example.test/api/catalog", "application/json", '{"category":"books"}')
    skill_ids = [row.skill_id for row in select_target_skills(profile, skills)]
    assert "xss" not in skill_ids
    assert "sql-injection" not in skill_ids


def test_html_form_selects_skillfiles_without_an_upfront_choice() -> None:
    skills = _skills()
    html = (
        '<form method="post" action="/login">'
        '<input name="username"><input type="password" name="password">'
        '<input type="hidden" name="csrf_token" value="x">'
        "</form>"
    )
    profile = profile_target("https://app.example.test/login", "text/html", html)
    rows = select_target_skills(profile, skills)
    skill_ids = [row.skill_id for row in rows]
    # The CSRF token field and the password field are the specific facts on
    # this page; generic metadata guidance (xss, session-management) yields
    # the bounded slots to them.
    assert "csrf" in skill_ids
    assert "sql-injection" in skill_ids
    assert len(rows) <= MAX_AUTO_SKILLS
    assert all(row.reasons for row in rows)
    assert skill_ids == [row.skill_id for row in sorted(rows, key=lambda row: (-row.score, row.skill_id))]


def test_graphql_and_jwt_markers_select_their_skillfiles() -> None:
    skills = _skills()
    profile = profile_target(
        "https://app.example.test/api/graphql",
        "application/json",
        '{"query":"{ viewer { id } }","authorization":"Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig"}',
    )
    skill_ids = {row.skill_id for row in select_target_skills(profile, skills)}
    assert {"graphql", "jwt"} <= skill_ids


def test_selection_is_deterministic_and_bounded() -> None:
    skills = _skills()
    profile = profile_target(
        "https://app.example.test/upload",
        "text/html",
        '<form enctype="multipart/form-data"><input type="file" name="file"></form>'
        '<script>postMessage; __proto__; new WebSocket("wss://app.example.test")</script>',
    )
    first = select_target_skills(profile, skills)
    second = select_target_skills(profile, skills)
    assert first == second
    assert 0 < len(first) <= MAX_AUTO_SKILLS


def test_generic_metadata_cannot_outrank_a_class_specific_trigger() -> None:
    from prometheus.target_skills import _SPECIFIC_TRIGGER_SCORE, _metadata_score

    # Observations nearly every page carries must stay below a specific trigger.
    assert _metadata_score(("input_parameter",)) < _SPECIFIC_TRIGGER_SCORE
    assert _metadata_score(("input_parameter", "html_response")) < _SPECIFIC_TRIGGER_SCORE
    assert _metadata_score(("session_observation",)) < _SPECIFIC_TRIGGER_SCORE
    # A recorded class-specific feature keeps its weight.
    assert _metadata_score(("input_parameter", "sql_context")) > _SPECIFIC_TRIGGER_SCORE
    assert _metadata_score(("api_endpoint", "object_path")) > _SPECIFIC_TRIGGER_SCORE


def test_shared_generic_metadata_does_not_crowd_out_specific_guidance() -> None:
    skills = _skills()
    html = '<form method="post" action="/login"><input name="user"><input name="pass"></form>'
    profile = profile_target("https://app.example.test/login", "text/html", html)
    rows = select_target_skills(profile, skills)
    # The login page carries generic observations; a specific class trigger must
    # still be able to win a bounded slot.
    assert rows
    assert any("recorded" not in row.reasons[0] for row in rows)


def test_login_page_with_extension_yields_session_and_credential_features() -> None:
    # Regression (AltoroJ /login.jsp): the session route check compared whole
    # path segments, so "login.jsp" never matched "login", and no feature
    # recorded the password field at all. SQL injection guidance was
    # therefore unreachable on a credential form.
    html = (
        '<a href="/swagger/index.html">REST API</a>'
        '<form action="doLogin" method="post" name="login">'
        '<input type="text" name="uid"><input type="password" name="passw">'
        "</form>"
    )
    profile = profile_target("http://testfire.net/login.jsp", "text/html", html)
    assert profile.has("session_observation")
    assert profile.has("password_field_observation")
    skill_ids = [row.skill_id for row in select_target_skills(profile, _skills())]
    assert "sql-injection" in skill_ids


def test_sql_context_selects_sql_injection() -> None:
    html = (
        '<form method="get" action="/search"><input name="q"></form>'
        "<p>You have an error in your SQL syntax near SELECT * FROM accounts WHERE id = ''</p>"
    )
    profile = profile_target("https://app.example.test/search", "text/html", html)
    assert profile.has("sql_context")
    assert "sql-injection" in [row.skill_id for row in select_target_skills(profile, _skills())]


def test_prose_swagger_word_alone_is_not_an_api_document() -> None:
    html = "<p>Our event booth demos swagger and openapi tooling.</p><form><input name='q'></form>"
    profile = profile_target("https://app.example.test/about", "text/html", html)
    assert not profile.has("api_doc_observation")


def test_invalid_maximum_is_rejected() -> None:
    with pytest.raises(ValueError):
        select_target_skills(
            profile_target("https://app.example.test/", "text/html", "<form><input></form>"), _skills(), maximum=0
        )
