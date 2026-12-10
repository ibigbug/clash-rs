def pytest_addoption(parser):
    parser.addoption("--guest", default="windows-x64", help="qemu-test inventory profile")
