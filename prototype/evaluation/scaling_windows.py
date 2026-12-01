"""Run the E5 generator and selector on Windows with a per-selection deadline.

Invoke from prototype/ with the same options as evaluation/scaling.py. A
long-lived worker reports case metadata after generation and context counting.
Only the selection that follows is subject to the deadline.
"""
import json
import multiprocessing
import tempfile
import time
from pathlib import Path

import scaling


def worker(connection, folder):
    policy = scaling.load_policy(scaling.POLICY_DIR)
    while True:
        params = connection.recv()
        if params is None:
            break
        m, k, c, seed, known = params
        path = Path(folder) / "case.json"
        path.write_text(json.dumps(scaling.generate(*params)), encoding="utf-8")
        case = scaling.load_case(str(path))
        recipient = case.recipients["op"]
        connection.send({
            "claims": m, "attributes": k, "configs_per_claim": c, "seed": seed,
            "knowledge_known": known, "units": len(case.units),
            "configurations": len(case.configurations),
            "contexts": len(scaling.recipient_contexts(case, recipient)),
        })
        start = time.perf_counter()
        selected = scaling.select(case, policy, recipient, None)
        elapsed = 1000 * (time.perf_counter() - start)
        connection.send({"outcome": selected.outcome, "timeout": False, "facts": selected.n_facts,
                         "candidates": selected.candidates, "ms": round(elapsed, 1)})
    connection.close()


class TimedWorker:
    def __init__(self, folder):
        self.folder = folder
        self.process = None
        self.connection = None

    def run(self, m, k, c, seed, known, policy, limit):
        if self.process is None:
            self.connection, child = multiprocessing.Pipe()
            self.process = multiprocessing.Process(target=worker, args=(child, self.folder))
            self.process.start()
            child.close()
        self.connection.send((m, k, c, seed, known))
        metadata = self.connection.recv()
        if self.connection.poll(limit):
            return {**metadata, **self.connection.recv()}
        self.process.kill()
        self.close()
        return {**metadata, "outcome": "ESCALATE", "timeout": True,
                "facts": None, "candidates": None, "ms": float(limit * 1000)}

    def close(self):
        if self.process is None:
            return
        if self.process.is_alive():
            try:
                self.connection.send(None)
            except (BrokenPipeError, EOFError, OSError):
                pass
        self.process.join()
        self.connection.close()
        self.process.close()
        self.process = None


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder:
        runner = TimedWorker(folder)
        try:
            scaling.main(run_case=runner.run)
        finally:
            runner.close()
