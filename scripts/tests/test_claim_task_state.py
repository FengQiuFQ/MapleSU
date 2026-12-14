"""Current-source task-state publication must reach the actual native build."""
from pathlib import Path
import importlib.util
import copy
import json
import sys
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))


def builder():
    name = "claim_task_state_test"
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts/build-ultra-manager-claim.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


class StagedBuild(Exception):
    pass


class ClaimTaskStateTests(unittest.TestCase):
    def test_current_native_build_compiles_the_task_state_dispatch(self):
        module = builder()
        (ROOT / ".tmp").mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT / ".tmp", prefix="claim-task-state-") as temporary:
            directory = Path(temporary)
            selection = directory / "sources.json"
            receipt = module.current_sources.freeze_current_sources(module, selection)
            module.current_sources.select_current_sources(module, selection, receipt["sha256"])
            # Stop only at the external compiler boundary. The production build
            # has already staged its exact sources, probes, inputs and Makefile.
            with patch.object(module, "kernel_environment", side_effect=StagedBuild):
                with self.assertRaises(StagedBuild):
                    module.build("android14-6.1", directory / "build")
            makefile = (directory / "build/android14-6.1/Makefile").read_text(encoding="utf-8")
            self.assertIn("-DMSU_MANAGEMENT_TASK_STATE_VERIFIED=1", makefile)
            self.assertNotIn("-DMSU_MANAGEMENT_TASK_STATE_VERIFIED=0", makefile)
            self.assertIn("-DMSU_MANAGEMENT_PROFILE_DOMAIN_VERIFIED=0", makefile)
            self.assertIn("manager_task_state.o manager_credential_domain.o", makefile)

    def test_task_state_metadata_binds_the_actual_dispatch_and_core_generation(self):
        module = builder()
        module.CURRENT_SOURCE_SELECTION = {"fixture": True}
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary)
            command = target / ".manager_management.o.cmd"
            command.write_text("clang -DMSU_MANAGEMENT_TASK_STATE_VERIFIED=1\n", encoding="utf-8")
            (target / "manager_management.o").write_bytes(b"fixture object identity")
            (target / "msu_resolver_build_config.json").write_text(json.dumps({
                "managementConfig": {"CONFIG_SECCOMP": "y", "CONFIG_SECCOMP_FILTER": "y"}}), encoding="utf-8")
            words = [0] * 53
            words[0], words[2], words[3], words[33] = 1, 1, 1, 5
            words[50:53] = [0, 1, 2]
            core = {"kernelMetadataComplete": True, "sourceQualification": {"metadataComplete": True},
                "compiledFacts": {"taskStateVerified": 1},
                "taskState": {"layoutValues": words, "objectIdentity": {"fixture": "task-state-object"}},
                "callbackParameters": {"task.validate": {"object": "manager_task_state",
                    "source": "msu_task_state_release_current", "parameterIndex": 0, "signature": "*fi(*v)"}},
                "nativeFunctionAbi": {"seccomp_filter_release": {"verified": True}}}
            payload = {"compiledLayouts": {"msu_task_state_compiled_layout": {"values": words}}}
            references = {name: [{"callers": ["msu_management_dispatch"]}] for name in
                          ("msu_task_state_release_current", "msu_management_validate_credentials")}
            with patch.object(module, "object_btf", return_value=SimpleNamespace(function=lambda name: "fi(*v)")), \
                    patch.object(module, "qualification_object_references", return_value=references):
                result = module.collect_task_state_abi(target, payload, core)
                self.assertTrue(result["metadataComplete"], result["missing"])
                self.assertFalse(result["targetQualified"])
                self.assertEqual(1, result["constants"]["MSU_MANAGEMENT_TASK_STATE_VERIFIED"])
                self.assertEqual("*fi(*v)", result["callbackOrigins"]["msu_task_state_release_current.validate"]["signature"])
                mutations = (
                    ("kernelMetadataComplete", False),
                    ("sourceQualification", {"metadataComplete": False}),
                    ("compiledFacts", {"taskStateVerified": 0}),
                    ("nativeFunctionAbi", {"seccomp_filter_release": {"verified": False}}),
                    ("callbackParameters", {"task.validate": dict(core["callbackParameters"]["task.validate"], signature="*fv()")}),
                )
                for key, value in mutations:
                    with self.subTest(mutation=key):
                        changed = copy.deepcopy(core)
                        changed[key] = value
                        rejected = module.collect_task_state_abi(target, payload, changed)
                        self.assertFalse(rejected["metadataComplete"])
                        self.assertTrue(rejected["missing"])
                command.write_text("clang -DMSU_MANAGEMENT_TASK_STATE_VERIFIED=0\n", encoding="utf-8")
                self.assertFalse(module.collect_task_state_abi(target, payload, core)["metadataComplete"])
                command.write_text("clang -DMSU_MANAGEMENT_TASK_STATE_VERIFIED=1\n", encoding="utf-8")
                references["msu_task_state_release_current"] = [{"callers": ["unrelated_function"]}]
                self.assertFalse(module.collect_task_state_abi(target, payload, core)["metadataComplete"])
                references["msu_task_state_release_current"] = [{"callers": ["msu_management_dispatch"]}]
                module.CURRENT_SOURCE_SELECTION = None
                self.assertFalse(module.collect_task_state_abi(target, payload, core)["metadataComplete"])


if __name__ == "__main__":
    unittest.main()
