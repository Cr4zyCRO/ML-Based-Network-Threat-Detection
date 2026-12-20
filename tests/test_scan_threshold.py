from scan_threshold import detect_scans

def test_scan_inside_one_window_is_detected():
    events = [(1000.0 + i * 0.1, "10.0.0.9", p) for i, p in enumerate(range(1, 151))]
    alerts = detect_scans(events)
    assert len(alerts) == 1
    assert alerts[0]["source"] == "10.0.0.9"

def test_scan_split_across_window_boundary_is_detected():
    # 120 ports in 4 seconds, straddling a 10 s block boundary
    events = [(1798.0, "10.0.0.9", p) for p in range(1, 61)]
    events += [(1802.0, "10.0.0.9", p) for p in range(61, 121)]
    assert len(detect_scans(events)) == 1

def test_normal_browsing_is_not_flagged():
    events = [(1000.0, "10.0.0.5", 443), (1000.1, "10.0.0.5", 80), (1000.2, "10.0.0.5", 53)]
    assert detect_scans(events) == []

def test_repeated_connections_to_one_port_are_not_a_scan():
    # brute-force style traffic: many connections, one port
    events = [(1000.0 + i * 0.1, "10.0.0.9", 22) for i in range(500)]
    assert detect_scans(events) == []

def test_slow_scan_is_currently_missed():
    # one port per second never reaches the threshold
    events = [(1000.0 + i, "10.0.0.9", p) for i, p in enumerate(range(1, 151))]
    assert detect_scans(events) == []

