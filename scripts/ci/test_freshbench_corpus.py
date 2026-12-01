import gzip
import hashlib
import json
import email.message
import email.utils
import io
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError, URLError

import freshbench_corpus as corpus


def entry(path, kind, project="p", arch="x86_64", data=b"x"):
    return {"path": path, "kind": kind, "project": project, "arch": arch,
            "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def refusal(code, **headers):
    message = email.message.Message()
    for name, value in headers.items():
        message[name.replace("_", "-")] = value
    return HTTPError("https://example.test/f", code, "refused", message, io.BytesIO(b""))


class FakeResponse(io.BytesIO):
    def __init__(self, data=b"ok", **headers):
        super().__init__(data)
        self.headers = email.message.Message()
        for name, value in headers.items():
            self.headers[name.replace("_", "-")] = value

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FreshbenchDownloadTests(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.TemporaryDirectory()
        self.addCleanup(self.root.cleanup)
        self.target = Path(self.root.name, "f")
        self.sleeps = []
        for patcher in (patch.object(corpus.time, "sleep", self.sleeps.append),
                        patch.object(corpus, "_GATE", corpus._Gate())):
            patcher.start()
            self.addCleanup(patcher.stop)

    def opener(self, *outcomes):
        calls = iter(outcomes)

        def open_(url, timeout):
            outcome = next(calls)
            if isinstance(outcome, BaseException):
                raise outcome
            return outcome

        patcher = patch.object(corpus, "_OPENER", MagicMock(open=open_))
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_a_429_waits_for_what_the_server_said_and_then_succeeds(self):
        self.opener(refusal(429, Retry_After="40"), FakeResponse(b"data"))
        corpus._download("https://example.test/f", self.target)
        self.assertEqual(self.target.read_bytes(), b"data")
        self.assertEqual(len(self.sleeps), 1)
        self.assertGreaterEqual(self.sleeps[0], 40)
        self.assertLess(self.sleeps[0], 40 + 7)

    def test_a_429_without_retry_after_waits_for_the_window_to_reset(self):
        self.opener(refusal(429, RateLimit='"resolvers";r=0;t=120'), FakeResponse())
        corpus._download("https://example.test/f", self.target)
        self.assertGreaterEqual(self.sleeps[0], 120)
        self.assertLess(self.sleeps[0], 127)

    def test_retry_after_may_be_an_http_date(self):
        when = email.utils.formatdate(time.time() + 90, usegmt=True)
        wait = corpus._refusal_wait(refusal(429, Retry_After=when).headers, 0)
        self.assertGreater(wait, 85)
        self.assertLess(wait, 100)
        self.assertLess(corpus._refusal_wait(refusal(429, Retry_After="garbage").headers, 0), 21)

    def test_a_429_with_no_hint_backs_off_exponentially_up_to_one_window(self):
        waits = [corpus._refusal_wait(email.message.Message(), a) for a in range(ATTEMPTS_FOR_TEST)]
        for wait, floor in zip(waits, (16, 31, 61, 121, 241)):
            self.assertGreaterEqual(wait, floor)
            self.assertLess(wait, floor + 5.01)
        self.assertTrue(all(w <= corpus.MAX_WAIT + 5 for w in waits))

    def test_one_refusal_pauses_every_thread_not_just_the_one_refused(self):
        self.opener(refusal(429, Retry_After="30"), FakeResponse())
        corpus._download("https://example.test/f", self.target)
        self.sleeps.clear()
        # Another download starting now (the clock is frozen by the mocked
        # sleep) still has to wait out the same pause.
        corpus._GATE.wait()
        self.assertEqual(len(self.sleeps), 1)
        self.assertGreater(self.sleeps[0], 25)

    def test_the_last_requests_of_a_window_are_not_spent(self):
        self.opener(FakeResponse(b"x"))
        corpus._note_quota(FakeResponse(RateLimit='"resolvers";r=3;t=200').headers)
        corpus._download("https://example.test/f", self.target)
        self.assertGreaterEqual(self.sleeps[0], 200)
        self.sleeps.clear()
        corpus._GATE = corpus._Gate()
        corpus._note_quota(FakeResponse(RateLimit='"resolvers";r=2000;t=200').headers)
        corpus._GATE.wait()
        self.assertEqual(self.sleeps, [])

    def test_giving_up_names_the_url_and_the_rate_limit_and_leaves_no_partial_file(self):
        self.opener(*[refusal(429, Retry_After="1") for _ in range(corpus.ATTEMPTS)])
        with self.assertRaises(corpus.DownloadError) as caught:
            corpus._download("https://example.test/f", self.target)
        message = str(caught.exception)
        self.assertIn("https://example.test/f", message)
        self.assertIn("HTTP 429", message)
        self.assertIn("rate limited", message)
        self.assertFalse(self.target.exists())
        self.assertFalse(self.target.with_name("f.part").exists())

    def test_a_missing_file_is_not_retried(self):
        self.opener(refusal(404), FakeResponse())
        with self.assertRaises(corpus.DownloadError) as caught:
            corpus._download("https://example.test/f", self.target)
        self.assertIn("HTTP 404", str(caught.exception))
        self.assertEqual(self.sleeps, [])

    def test_a_server_error_or_dropped_connection_is_retried(self):
        self.opener(refusal(503), URLError("reset"), FakeResponse(b"fine"))
        corpus._download("https://example.test/f", self.target)
        self.assertEqual(self.target.read_bytes(), b"fine")
        self.assertEqual(self.sleeps, [1, 2])

    def test_the_first_failure_drops_the_files_still_queued(self):
        entries = [entry(f"stripped/gcc-O2/p/{n}", "stripped") for n in range(60)]
        release = threading.Event()
        lock = threading.Lock()
        started = []

        class Pool(ThreadPoolExecutor):
            def shutdown(self, wait=True, *, cancel_futures=False):
                super().shutdown(wait=False, cancel_futures=cancel_futures)
                # Only now may the downloads that were already running finish.
                release.set()
                super().shutdown(wait=wait)

        def fetch(wanted, root):
            with lock:
                started.append(wanted["path"])
                first = len(started) == 1
            if first:
                raise corpus.DownloadError("first file failed")
            # Held until the queue has been cancelled, so no worker can get
            # past the two running now, whatever the scheduler does.
            self.assertTrue(release.wait(30))
            return Path(root)

        with patch.object(corpus, "fetch", fetch), patch.object(corpus, "ThreadPoolExecutor", Pool):
            with self.assertRaises(corpus.DownloadError):
                corpus.fetch_all(entries, Path(self.root.name), workers=2)
        # The failed call, the one running beside it, and at most one the
        # failed worker took before the queue was cancelled.
        self.assertLessEqual(len(started), 3)


ATTEMPTS_FOR_TEST = 5


class FreshbenchCorpusTests(unittest.TestCase):
    def test_scoring_files_are_the_units_binaries_targets_and_arch_sources(self):
        entries = [
            entry("stripped/gcc-O2/p/a", "stripped"),
            entry("binaries/gcc-O2/p/a", "binary"),
            entry("truth/gcc-O2/p/targets.json", "ground_truth"),
            entry("sources/x86_64/p/a.c", "source"),
            entry("sources/i686/p/a.c", "source", arch="i686"),
            entry("stripped/gcc-O0/p/a", "stripped"),
            entry("stripped/gcc-O2/q/a", "stripped", project="q"),
            entry("projects/p/LICENSE", "license"),
        ]
        chosen = {e["path"] for e in corpus.scoring_files(entries, {("gcc-O2", "p")})}
        self.assertEqual(chosen, {"stripped/gcc-O2/p/a", "binaries/gcc-O2/p/a",
                                  "truth/gcc-O2/p/targets.json", "sources/x86_64/p/a.c"})

    def test_a_manifest_with_another_hash_is_refused(self):
        with tempfile.TemporaryDirectory() as root:
            Path(root, "manifest.jsonl.gz").write_bytes(gzip.compress(b'{"path": "x"}\n'))
            with self.assertRaises(SystemExit):
                corpus.manifest(Path(root))
            self.assertFalse(Path(root, "manifest.jsonl.gz").exists(), "a bad cached manifest is dropped")

    def test_a_downloaded_file_that_differs_from_the_manifest_is_refused(self):
        wanted = entry("stripped/gcc-O2/p/a", "stripped", data=b"expected")

        def wrong(url, target):
            Path(target).parent.mkdir(parents=True, exist_ok=True)
            Path(target).write_bytes(b"tampered")

        with tempfile.TemporaryDirectory() as root, patch.object(corpus, "_download", wrong):
            with self.assertRaises(SystemExit):
                corpus.fetch(wanted, Path(root))

    def test_a_file_already_present_and_matching_is_not_downloaded_again(self):
        wanted = entry("stripped/gcc-O2/p/a", "stripped", data=b"ok")
        with tempfile.TemporaryDirectory() as root:
            target = Path(root, "m1", wanted["path"])
            target.parent.mkdir(parents=True)
            target.write_bytes(b"ok")
            with patch.object(corpus, "_download", side_effect=AssertionError("downloaded")):
                self.assertEqual(corpus.fetch(wanted, Path(root)), target)

    def test_measurement_env_has_no_error_reporting(self):
        with patch.dict("os.environ", {"SENTRY_DSN": "x", "FISSION_SENTRY": "1", "PATH": "/bin"}):
            env = corpus.telemetry_free_env()
        self.assertNotIn("SENTRY_DSN", env)
        self.assertNotIn("FISSION_SENTRY", env)
        self.assertEqual(env["PATH"], "/bin")


if __name__ == "__main__":
    unittest.main()
