from fwmigrate.source_reporting.identity_names import directory_group_fields


def test_simple_dn_and_container_names():
    assert directory_group_fields("CN=Team,CN=Users,DC=Example,DC=Org") == {
        "directory_group_name": "Team",
        "directory_location": "Users",
        "directory_domain": "example.org",
    }


def test_escaped_commas_and_utf8():
    fields = directory_group_fields(r"CN=Ops\, East,OU=R\C3\A9seau,DC=example,DC=org")
    assert fields["directory_group_name"] == "Ops, East"
    assert fields["directory_location"] == "Réseau"
    assert fields["directory_domain"] == "example.org"
    assert directory_group_fields(r"CN=A\+B,DC=example")["directory_group_name"] == "A+B"


def test_ambiguous_and_non_dn_names_stay_verbatim():
    for identifier in (
        "plain-group", r"EXAMPLE\Team", "CN=A+UID=42,DC=example",
        "CN=Team,broken", "CN=Team,DC=example,OU=outside",
        r"CN=\FF,DC=example", "CN=#0402abcd,DC=example",
    ):
        assert directory_group_fields(identifier) == {
            "directory_group_name": identifier,
            "directory_location": None,
            "directory_domain": None,
        }
