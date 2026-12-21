def test_import_star() -> None:
    ns: dict[str, object] = {}
    exec("from hlid import *", ns)
    exported = {k for k in ns if k != "__builtins__"}
    assert exported == {"HLID", "HLIDGenerator", "hlid", "hlid_monotonic", "__version__"}
