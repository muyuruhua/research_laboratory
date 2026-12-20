import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


class ImageUserPreservationTests(unittest.TestCase):
    def test_production_image_builder_restores_base_image_user(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            (repo / "LoopFuzz").mkdir(parents=True)
            (repo / "aflnet").mkdir()
            (repo / "benchmark/scripts/analysis").mkdir(parents=True)
            (repo / "LoopFuzz/Makefile").write_text("all:\n\ttrue\n")
            (repo / "aflnet/Makefile").write_text("all:\n\ttrue\n")
            (repo / "benchmark/scripts/analysis/coverage_v4.py").write_text("pass\n")
            subject = root / "subject"
            subject.mkdir()
            (subject / "run.sh").write_text("#!/bin/sh\nexit 0\n")
            (subject / "cov_script.sh").write_text("#!/bin/sh\nexit 0\n")
            snapshot = root / "snapshot/execution"
            snapshot.mkdir(parents=True)
            for name in ("prepare_production_image.sh", "stage_native_subject.py"):
                (snapshot / name).write_bytes(
                    (ROOT / "benchmark/scripts/execution" / name).read_bytes()
                )

            bin_dir = root / "bin"
            bin_dir.mkdir()
            docker = bin_dir / "docker"
            docker.write_text(
                "#!/bin/bash\n"
                "if [[ $1 == image && $2 == inspect ]]; then echo ubuntu; exit 0; fi\n"
                "if [[ $1 == build ]]; then for arg in \"$@\"; do context=$arg; done; "
                "cp \"$context/Dockerfile\" \"$DOCKERFILE_CAPTURE\"; "
                "printf '%s\\n' \"$*\" > \"$DOCKER_ARGS_CAPTURE\"; exit 0; fi\n"
                "exit 91\n"
            )
            docker.chmod(0o755)
            capture = root / "production.Dockerfile"
            args_capture = root / "docker.args"
            env = os.environ.copy()
            env.update(PATH=f"{bin_dir}:{env['PATH']}", PROJECT_ROOT=str(repo),
                       DOCKERFILE_CAPTURE=str(capture),
                       DOCKER_ARGS_CAPTURE=str(args_capture))
            result = subprocess.run(
                ["bash", str(snapshot / "prepare_production_image.sh"),
                 "bftpd", "aflnet", "bftpd:latest", str(subject)],
                cwd=ROOT, env=env, text=True, capture_output=True,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            dockerfile = capture.read_text()
            self.assertIn("ARG BASE_USER", dockerfile)
            self.assertIn("USER ${BASE_USER}", dockerfile)
            self.assertIn("chown -R ${BASE_USER}", dockerfile)
            self.assertIn("--build-arg BASE_USER=ubuntu", args_capture.read_text())

    def test_stateafl_image_builder_restores_base_image_user(self):
        script = (ROOT / "benchmark/scripts/execution/build_native_stateafl.sh").read_text()
        self.assertIn("docker image inspect --format", script)
        self.assertIn("ARG BASE_USER", script)
        self.assertIn("USER ${BASE_USER}", script)
        self.assertIn("chown -R ${BASE_USER}", script)

    def test_stateafl_missing_image_message_uses_shared_builder(self):
        script = (ROOT / "benchmark/scripts/execution/profuzzbench_exec_common_dev.sh").read_text()
        self.assertIn("profuzzbench_build_stateafl.sh", script)
        self.assertNotIn("docker build -f Dockerfile-stateafl", script)


if __name__ == "__main__":
    unittest.main()
