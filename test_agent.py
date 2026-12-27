import unittest
import agent

def ssh(minute, result="Failed", ip="203.0.113.9"):
    return f"2026-12-24T10:{minute:02d}:00+01:00 srv sshd[1]: {result} password for root from {ip} port 5000 ssh2"

def rules(lines):
    return [r for f in agent.detect(agent.parse(lines)) for r in f["rules"]]

class TestAgent(unittest.TestCase):
    def test_bruteforce(self):
        self.assertEqual(rules([ssh(0)] * 6), ["ssh_bruteforce"])

    def test_success_after_failures(self):
        self.assertEqual(rules([ssh(0)] * 5 + [ssh(1, "Accepted")]), ["success_after_failures"])

    def test_slow_failures_ignored(self):
        self.assertEqual(rules([ssh(m) for m in (0, 10, 20, 30, 40, 50)]), [])

    def test_allowlist_never_blocked(self):
        self.assertIsNone(agent.command_for("192.168.56.20", "block_ip"))

    def test_bad_model_output_fails_safe(self):
        self.assertEqual(agent.validate("rm -rf /")["verdict"], "needs_review")

if __name__ == "__main__":
    unittest.main()
