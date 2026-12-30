"""Run the pinned 1002 test with the full v6.18.38 context and verify the prepared driver."""
from hashlib import sha256
from pathlib import Path
import subprocess
import tempfile

DRIVER = Path("drivers/hwspinlock/qcom_hwspinlock.c")
PATCH = Path("target/linux/qualcommax/patches-6.18/1002-hwspinlock-qcom-bound-max-register-by-resource.patch")
TEST = Path("tests/test-qcom-hwspinlock-regmap-boundary.sh")
FIXTURE = Path("tests/fixtures/qcom-hwspinlock-probe-mmio-v6.18.c")
OLD = "91077e1684b94c3143693ce5d760c3dfaeaba1b1bcc621765ee8805275006343"
EXTENDED = "0c01f74915cfc46e2cb6825bb6193f1134a66e0ab5094c576acf36c1935ae2a8"


def checked(path, digest):
    if not path.is_file() or path.resolve() != path.absolute():
        raise ValueError(f"not a regular direct path: {path}")
    data = path.read_bytes()
    if sha256(data).hexdigest() != digest:
        raise ValueError(f"unexpected input: {path}")
    return data


def main():
    test = checked(TEST, "94cd3d9e1ee2180182209066e162ccbbae4d8bc930c829f77ebe494e0427ee47")
    fixture = checked(FIXTURE, OLD)
    checked(PATCH, "c4dcc5d68759400a52d413309f3d078926c776766558b19c26e8a65b450a98fc")
    prepared, = Path("build_dir").glob("target-*/linux-qualcommax_ipq807x/linux-6.18.38/" + str(DRIVER))
    data = checked(prepared, "f5a4812b6c5a07d05b33614c965bee89d9bf236449eb71ab6aed9dc91d58dc57")
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory).resolve()
        driver = root / DRIVER
        driver.parent.mkdir(parents=True)
        driver.write_bytes(data)
        # Bind both sides of the full hunk to the real prepared tree. No fuzz.
        apply = ["git", "apply", "-p1", str(PATCH.absolute())]
        subprocess.run(apply + ["--reverse"], cwd=root, check=True)
        original = checked(driver, "61d38f7450c37497785625ea7dfc4dbe4001b6a044de0d0ec66ae4fa32da5801")
        subprocess.run(apply, cwd=root, check=True)
        if driver.read_bytes() != data:
            raise ValueError("1002 round trip differs")
        # The pinned excerpt ends at '}'. Take the two new context lines from
        # the verified kernel and change only the fixture digest in a private copy.
        fragment = fixture[fixture.index(b"static struct regmap *"):]
        if original.count(fragment) != 1 or test.count(OLD.encode()) != 1:
            raise ValueError("unexpected fixture or test")
        end = original.index(fragment) + len(fragment)
        context = b"".join(original[end:].splitlines(keepends=True)[:2])
        extended = root / FIXTURE
        extended.parent.mkdir(parents=True)
        extended.write_bytes(fixture + context)
        checked(extended, EXTENDED)
        script = root / TEST
        script.write_bytes(test.replace(OLD.encode(), EXTENDED.encode()))
        subprocess.run(["sh", str(script), str(PATCH.absolute())], cwd=root, check=True)
        print("1002 prepared and upstream round trip verified, test-only fixture", EXTENDED)


if __name__ == "__main__":
    main()
