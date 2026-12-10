import pytest
from tun_probe import verify_arm_probe, verify_echo


@pytest.mark.parametrize("installed,before", [(False, ["oem7.inf"]), (True, [])])
def test_require_correct_starting_driver_state(installed, before):
    report = {"drivers_before": before, "drivers_after": ["oem7.inf"]}
    with pytest.raises(ValueError, match="driver state"):
        verify_arm_probe(None, None, report, installed=installed)


@pytest.mark.parametrize(
    "interface,adapter", [("utun", "utun12"), ("Wintun", "TunRsEmbedQA")]
)
def test_echo_requires_both_protocols_and_half_close(interface, adapter):
    lines = [
        f"opened {adapter} mtu=1500",
        "read outbound UDP payload (21 bytes) from TUN",
        "UDP echo received from 192.0.2.2:41414 (21 bytes)",
        f"TCP peer verified 8192 bytes from {interface} and received client FIN",
        "TCP echo verified from 192.0.2.2:41415 (8192 bytes), EOF received",
    ]
    verify_echo("\r\n".join(lines), interface)
    for index in range(len(lines)):
        with pytest.raises(ValueError):
            verify_echo("\n".join(lines[:index] + lines[index + 1 :]), interface)
