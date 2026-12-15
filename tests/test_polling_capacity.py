import pytest

from repeater.polling.capacity import Capacity


def key(n):
    return f"{n:064x}"


def owners(*nodes):
    return {key(n): {"requested": True, "role": "polling"} for n in nodes}


def allocate(capacity, entries, eligible, age=0, coordinated=True):
    return capacity.allocate(
        entries, [key(n) for n in eligible],
        owners_age_seconds=age, coordinated=coordinated,
    )


def test_local_priority_and_shrinking_offer():
    cap = Capacity((key(1), key(2), key(3)), 5, True)
    assigned = allocate(cap, owners(1, 4, 5, 6), [1, 4, 5, 6])
    assert assigned == (key(4), key(5))
    assert cap.free_slots(assigned) == 0
    cap = Capacity((*cap.local, key(4)), 5, True)
    assert allocate(cap, owners(4, 5, 6), [4, 5, 6]) == (key(5),)


def test_opt_in_and_expiry():
    assert allocate(Capacity(offer_unused=False), owners(1), [1]) == ()
    cap = Capacity(offer_unused=True)
    assert allocate(cap, owners(1), [1], age=1801) == ()
    assert allocate(cap, owners(1), [1], coordinated=False) == ()
    assert allocate(cap, owners(1), []) == ()


def test_roles_and_case_normalization():
    cap = Capacity((("AB" * 32),), 3, True)
    entries = {
        "ab" * 32: {"requested": True, "role": "polling"},
        key(1): {"requested": True, "role": "standby", "standby_rank": 2},
        key(2): {"requested": True, "role": "polling"},
        key(3): {"requested": True, "role": "standby", "standby_rank": 1},
        key(4): {"requested": True, "role": "excluded"},
        key(5): {"requested": False, "role": "polling"},
    }
    assert allocate(cap, entries, [1, 2, 3, 4, 5]) == (key(2), key(3))


def test_configured_targets_remain_above_offer_limit():
    cap = Capacity((key(1), key(2)), 1, True)
    assert len(cap.local) == 2
    assert cap.offered == 0
    assert allocate(cap, owners(3), [3]) == ()
    with pytest.raises(ValueError):
        Capacity(("not a public key",))
    with pytest.raises(ValueError):
        Capacity(max_slots=9)
