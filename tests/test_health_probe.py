import asyncio
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / 'Sources'))
from health_probe import HealthProbe


class HealthWorkerTests(unittest.IsolatedAsyncioTestCase):
    async def test_reuses_process_and_restarts_on_generation_change(self):
        worker = HealthProbe((sys.executable, '-u', '-c',
            'import sys,json; [print(json.dumps(dict(ok=True,kind="ok",status=200)),flush=True) for line in sys.stdin]'))
        try:
            self.assertIsNone(await worker.probe(7893, generation=1))
            first = worker.process
            self.assertIsNone(await worker.probe(7893, generation=1))
            self.assertIs(worker.process, first)
            self.assertIsNone(await worker.probe(7893, generation=2))
            self.assertIsNot(worker.process, first)
            self.assertIsNotNone(first.returncode)
        finally:
            await worker.close()

    async def test_malformed_or_partial_success_is_never_healthy(self):
        for report in ['{}', '{"ok":true,"kind":"ok","status":503}', 'not-json']:
            script = 'import sys; [print(' + repr(report) + ',flush=True) for line in sys.stdin]'
            worker = HealthProbe((sys.executable, '-u', '-c', script))
            try:
                result = await worker.probe(7893)
                self.assertIsNotNone(result)
                self.assertFalse(result.retryable)
                self.assertIsNone(worker.process)
            finally:
                await worker.close()

    async def test_cancellation_kills_and_reaps_stalled_worker(self):
        worker = HealthProbe((sys.executable, '-u', '-c', 'import time; time.sleep(60)'))
        task = asyncio.create_task(worker.probe(7893))
        try:
            for _ in range(100):
                if worker.process is not None: break
                await asyncio.sleep(0.01)
            process = worker.process
            self.assertIsNotNone(process)
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
            self.assertIsNone(worker.process)
            self.assertIsNotNone(process.returncode)
        finally:
            await worker.close()

    async def test_oversize_reply_and_worker_exit_fail_closed(self):
        for script in ["print('x' * 9000, flush=True)", "pass"]:
            worker = HealthProbe((sys.executable, '-u', '-c', script))
            try:
                result = await worker.probe(7893)
                self.assertIsNotNone(result)
                self.assertFalse(result.retryable)
                self.assertIsNone(worker.process)
            finally:
                await worker.close()
