from repeater.polling.routes import DirectRoutes


def test_radio_is_selected_only_from_fresh_full_key_observation():
    routes = DirectRoutes()
    a, b = "ab" * 32, "ab" + "cd" * 31
    routes.observe(a, "north", now=10, snr=10)
    routes.observe(a, "south", now=20, snr=5)
    assert routes.choose(a, ["north", "south"], now=21) == "south"
    assert routes.choose(a, ["north"], now=21) == "north"
    assert routes.choose(b, ["north", "south"], now=21) is None
    assert routes.choose(a, ["south"], now=86420) is None
