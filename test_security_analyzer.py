from security_analyzer import dns_name_matches


def test_exact_match():
    assert dns_name_matches("Example.com", "example.com")


def test_wildcard_covers_one_label():
    assert dns_name_matches("www.example.com", "*.example.com")
    assert not dns_name_matches("a.b.example.com", "*.example.com")
    assert not dns_name_matches("example.com", "*.example.com")
