use bearnotesmcp::bear::{build_bear_url, BearAction, BearParams};
use serde_json::json;

fn params() -> BearParams {
    BearParams::default()
}

#[test]
fn note_selectors_are_exact() {
    let by_id = BearParams {
        id: Some("NOTE-ID".to_owned()),
        ..params()
    };
    assert_eq!(
        build_bear_url(BearAction::OpenNote, &by_id, None).unwrap(),
        "bear://x-callback-url/open-note?id=NOTE-ID"
    );

    let by_title = BearParams {
        title: Some("A title".to_owned()),
        header: Some("Section".to_owned()),
        ..params()
    };
    assert_eq!(
        build_bear_url(BearAction::OpenNote, &by_title, None).unwrap(),
        "bear://x-callback-url/open-note?title=A%20title&header=Section"
    );

    let both = BearParams {
        id: Some("id".to_owned()),
        title: Some("title".to_owned()),
        ..params()
    };
    assert!(build_bear_url(BearAction::OpenNote, &both, None).is_err());
    assert!(build_bear_url(BearAction::OpenNote, &params(), None).is_err());
}

#[test]
fn create_note_encodes_untrusted_values() {
    let params = BearParams {
        title: Some("A & B".to_owned()),
        text: Some("line 1\nline 2&token=attacker&x-success=https://evil.example".to_owned()),
        tags: Some("one,two/three".to_owned()),
        ..params()
    };
    let url = build_bear_url(BearAction::CreateNote, &params, None).unwrap();
    assert!(url.starts_with("bear://x-callback-url/create?"));
    assert!(url.contains("title=A%20%26%20B"));
    assert!(url.contains(
        "line%201%0Aline%202%26token%3Dattacker%26x-success%3Dhttps%3A%2F%2Fevil.example"
    ));
    assert!(url.contains("tags=one%2Ctwo%2Fthree"));
    assert!(!url.contains("&token="));
    assert!(!url.contains("&x-success="));
}

#[test]
fn add_text_supports_modes_and_rejects_invalid_input() {
    let append = BearParams {
        id: Some("note".to_owned()),
        text: Some("Added".to_owned()),
        mode: Some("append".to_owned()),
        new_line: Some(true),
        ..params()
    };
    assert_eq!(
        build_bear_url(BearAction::AddText, &append, None).unwrap(),
        "bear://x-callback-url/add-text?id=note&text=Added&mode=append&new_line=yes"
    );

    let replace = BearParams {
        mode: Some("replace_all".to_owned()),
        ..append.clone()
    };
    assert!(build_bear_url(BearAction::AddText, &replace, None)
        .unwrap()
        .contains("mode=replace_all"));

    let invalid = BearParams {
        mode: Some("invalid".to_owned()),
        ..append
    };
    assert!(build_bear_url(BearAction::AddText, &invalid, None).is_err());
}

#[test]
fn token_required_actions_reject_missing_tokens() {
    for action in [
        BearAction::Search,
        BearAction::OpenTag,
        BearAction::Tags,
        BearAction::Today,
        BearAction::Todo,
        BearAction::Untagged,
    ] {
        let params = BearParams {
            name: Some("tag".to_owned()),
            ..params()
        };
        assert!(build_bear_url(action, &params, None).is_err());
        let url = build_bear_url(action, &params, Some("secret-token")).unwrap();
        assert!(url.contains("token=secret-token"));
    }
}

#[test]
fn non_token_actions_do_not_leak_tokens() {
    let selector = BearParams {
        id: Some("note".to_owned()),
        text: Some("text".to_owned()),
        ..params()
    };
    for action in [
        BearAction::OpenNote,
        BearAction::CreateNote,
        BearAction::AddText,
        BearAction::Trash,
        BearAction::Archive,
    ] {
        let url = build_bear_url(action, &selector, Some("secret-token")).unwrap();
        assert!(!url.contains("token="), "action {action}");
    }
}

#[test]
fn destructive_actions_require_exactly_one_selector() {
    for action in [BearAction::Trash, BearAction::Archive] {
        assert!(build_bear_url(action, &params(), None).is_err());
        let both = BearParams {
            id: Some("note".to_owned()),
            search: Some("query".to_owned()),
            ..params()
        };
        assert!(build_bear_url(action, &both, None).is_err());

        let by_id = BearParams {
            id: Some("note".to_owned()),
            ..params()
        };
        assert!(build_bear_url(action, &by_id, None)
            .unwrap()
            .contains("id=note"));
        let by_search = BearParams {
            search: Some("old notes".to_owned()),
            ..params()
        };
        assert!(build_bear_url(action, &by_search, None)
            .unwrap()
            .contains("search=old%20notes"));
    }
}

#[test]
fn stored_params_reject_injected_fields() {
    for value in [
        json!({"token": "attacker"}),
        json!({"x-success": "https://evil.example"}),
        json!({"x-error": "https://evil.example"}),
        json!({"unknown": "value"}),
    ] {
        assert!(serde_json::from_value::<BearParams>(value).is_err());
    }
}

#[test]
fn action_paths_match_bear_api() {
    for (action, path) in [
        (BearAction::OpenNote, "open-note"),
        (BearAction::CreateNote, "create"),
        (BearAction::AddText, "add-text"),
        (BearAction::Search, "search"),
        (BearAction::OpenTag, "open-tag"),
        (BearAction::Tags, "tags"),
        (BearAction::Today, "today"),
        (BearAction::Todo, "todo"),
        (BearAction::Untagged, "untagged"),
        (BearAction::Trash, "trash"),
        (BearAction::Archive, "archive"),
    ] {
        assert_eq!(action.path(), path);
    }
}
