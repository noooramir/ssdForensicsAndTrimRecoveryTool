<<<<<<< HEAD
"""
tests/test_phase1.py
=====================
Unit tests for Phase 1 — project structure and configuration.
Run with:  python -m pytest tests/ -v
"""

import os
import sys
import json
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))


class TestProjectStructure:
    """Verify all required files and directories exist."""

    BASE = os.path.join(os.path.dirname(__file__), "..")

    def path(self, *parts):
        return os.path.join(self.BASE, *parts)

    def test_modules_dir_exists(self):
        assert os.path.isdir(self.path("modules"))

    def test_signatures_dir_exists(self):
        assert os.path.isdir(self.path("signatures"))

    def test_output_dir_exists(self):
        assert os.path.isdir(self.path("output"))

    def test_main_py_exists(self):
        assert os.path.isfile(self.path("main.py"))

    def test_requirements_txt_exists(self):
        assert os.path.isfile(self.path("requirements.txt"))

    def test_modules_init_exists(self):
        assert os.path.isfile(self.path("modules", "__init__.py"))

    def test_all_module_stubs_exist(self):
        modules = [
            "ssd_info.py",
            "trim_detector.py",
            "file_carver.py",
            "wear_levelling.py",
            "report_generator.py",
        ]
        for m in modules:
            assert os.path.isfile(self.path("modules", m)), f"Missing: modules/{m}"

    def test_signatures_json_exists(self):
        assert os.path.isfile(self.path("signatures", "file_signatures.json"))


class TestSignatureDatabase:
    """Validate the file signature JSON database."""

    @pytest.fixture
    def signatures(self):
        path = os.path.join(os.path.dirname(__file__),
                            "..", "signatures", "file_signatures.json")
        with open(path) as f:
            return json.load(f)

    def test_json_is_valid(self, signatures):
        assert isinstance(signatures, dict)

    def test_minimum_signatures(self, signatures):
        assert len(signatures) >= 5, "Need at least 5 file signatures"

    def test_each_sig_has_header(self, signatures):
        for name, sig in signatures.items():
            assert "header" in sig, f"{name} missing 'header'"
            assert sig["header"], f"{name} header is empty"

    def test_each_sig_has_extension(self, signatures):
        for name, sig in signatures.items():
            assert "extension" in sig, f"{name} missing 'extension'"

    def test_header_is_valid_hex(self, signatures):
        for name, sig in signatures.items():
            header = sig["header"]
            try:
                bytes.fromhex(header)
            except ValueError:
                pytest.fail(f"{name} header '{header}' is not valid hex")

    def test_known_types_present(self, signatures):
        for required in ["JPEG", "PDF", "PNG"]:
            assert required in signatures, f"Missing required type: {required}"


class TestMainPySyntax:
    """Verify main.py has no syntax errors and key functions exist."""

    @staticmethod
    def _read_main_source_text():
        path = os.path.join(os.path.dirname(__file__), "..", "main.py")
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()

    def test_main_py_syntax(self):
        path = os.path.join(os.path.dirname(__file__), "..", "main.py")
        with open(path, "rb") as f:
            source = f.read()
        try:
            compile(source, "main.py", "exec")
        except SyntaxError as e:
            pytest.fail(f"main.py syntax error: {e}")

    def test_main_py_has_parse_arguments(self):
        source = self._read_main_source_text()
        assert "def parse_arguments" in source

    def test_main_py_has_status_function(self):
        source = self._read_main_source_text()
        assert "def status" in source

    def test_main_py_has_run_analysis(self):
        source = self._read_main_source_text()
        assert "def run_analysis" in source


class TestRequirements:
    """Validate requirements.txt lists expected packages."""

    @pytest.fixture
    def requirements(self):
        path = os.path.join(os.path.dirname(__file__), "..", "requirements.txt")
        with open(path) as f:
            return f.read()

    def test_pytsk3_listed(self, requirements):
        assert "pytsk3" in requirements

    def test_reportlab_listed(self, requirements):
        assert "reportlab" in requirements

    def test_colorama_listed(self, requirements):
        assert "colorama" in requirements

    def test_construct_listed(self, requirements):
        assert "construct" in requirements
=======
"""
tests/test_phase1.py
=====================
Unit tests for Phase 1 — project structure and configuration.
Run with:  python -m pytest tests/ -v
"""

import os
import sys
import json
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))


class TestProjectStructure:
    """Verify all required files and directories exist."""

    BASE = os.path.join(os.path.dirname(__file__), "..")

    def path(self, *parts):
        return os.path.join(self.BASE, *parts)

    def test_modules_dir_exists(self):
        assert os.path.isdir(self.path("modules"))

    def test_signatures_dir_exists(self):
        assert os.path.isdir(self.path("signatures"))

    def test_output_dir_exists(self):
        assert os.path.isdir(self.path("output"))

    def test_main_py_exists(self):
        assert os.path.isfile(self.path("main.py"))

    def test_requirements_txt_exists(self):
        assert os.path.isfile(self.path("requirements.txt"))

    def test_modules_init_exists(self):
        assert os.path.isfile(self.path("modules", "__init__.py"))

    def test_all_module_stubs_exist(self):
        modules = [
            "ssd_info.py",
            "trim_detector.py",
            "file_carver.py",
            "wear_levelling.py",
            "report_generator.py",
        ]
        for m in modules:
            assert os.path.isfile(self.path("modules", m)), f"Missing: modules/{m}"

    def test_signatures_json_exists(self):
        assert os.path.isfile(self.path("signatures", "file_signatures.json"))


class TestSignatureDatabase:
    """Validate the file signature JSON database."""

    @pytest.fixture
    def signatures(self):
        path = os.path.join(os.path.dirname(__file__),
                            "..", "signatures", "file_signatures.json")
        with open(path) as f:
            return json.load(f)

    def test_json_is_valid(self, signatures):
        assert isinstance(signatures, dict)

    def test_minimum_signatures(self, signatures):
        assert len(signatures) >= 5, "Need at least 5 file signatures"

    def test_each_sig_has_header(self, signatures):
        for name, sig in signatures.items():
            assert "header" in sig, f"{name} missing 'header'"
            assert sig["header"], f"{name} header is empty"

    def test_each_sig_has_extension(self, signatures):
        for name, sig in signatures.items():
            assert "extension" in sig, f"{name} missing 'extension'"

    def test_header_is_valid_hex(self, signatures):
        for name, sig in signatures.items():
            header = sig["header"]
            try:
                bytes.fromhex(header)
            except ValueError:
                pytest.fail(f"{name} header '{header}' is not valid hex")

    def test_known_types_present(self, signatures):
        for required in ["JPEG", "PDF", "PNG"]:
            assert required in signatures, f"Missing required type: {required}"


class TestMainPySyntax:
    """Verify main.py has no syntax errors and key functions exist."""

    @staticmethod
    def _read_main_source_text():
        path = os.path.join(os.path.dirname(__file__), "..", "main.py")
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()

    def test_main_py_syntax(self):
        path = os.path.join(os.path.dirname(__file__), "..", "main.py")
        with open(path, "rb") as f:
            source = f.read()
        try:
            compile(source, "main.py", "exec")
        except SyntaxError as e:
            pytest.fail(f"main.py syntax error: {e}")

    def test_main_py_has_parse_arguments(self):
        source = self._read_main_source_text()
        assert "def parse_arguments" in source

    def test_main_py_has_status_function(self):
        source = self._read_main_source_text()
        assert "def status" in source

    def test_main_py_has_run_analysis(self):
        source = self._read_main_source_text()
        assert "def run_analysis" in source


class TestRequirements:
    """Validate requirements.txt lists expected packages."""

    @pytest.fixture
    def requirements(self):
        path = os.path.join(os.path.dirname(__file__), "..", "requirements.txt")
        with open(path) as f:
            return f.read()

    def test_pytsk3_listed(self, requirements):
        assert "pytsk3" in requirements

    def test_reportlab_listed(self, requirements):
        assert "reportlab" in requirements

    def test_colorama_listed(self, requirements):
        assert "colorama" in requirements

    def test_construct_listed(self, requirements):
        assert "construct" in requirements
>>>>>>> 1788ecad990b5f282bd05032e0795964a14cfc68
