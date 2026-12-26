from fraudcopilot.re.callgraph import witness


def test_bounded_direction_and_sites():
    def body(*targets):
        return {
            "calls": [{"target": t, "offset": i * 2} for i, t in enumerate(targets)]
        }

    g = {"A": body("read()", "B"), "B": body("C"), "C": body("write()")}
    route = witness(g, {"read"}, {"write"}, 2)
    assert [s["from"] for s in route] == ["A", "A", "B", "C"]
    assert witness(g, {"read"}, {"write"}, 1) is None
    assert witness({"A": body("write()", "read()")}, {"read"}, {"write"}) is None
    assert (
        witness({"A": body("read()"), "B": body("write()")}, {"read"}, {"write"})
        is None
    )
