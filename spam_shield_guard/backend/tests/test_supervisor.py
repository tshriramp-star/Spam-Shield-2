import unittest
from unittest.mock import Mock, patch

from desktop.tray import ServiceSupervisor


class SupervisorTests(unittest.TestCase):
    @patch("desktop.tray.subprocess.Popen")
    def test_service_restarts_after_unexpected_exit(self, popen):
        first = Mock()
        first.poll.return_value = None
        second = Mock()
        second.poll.return_value = None
        popen.side_effect = [first, second]
        supervisor = ServiceSupervisor(command=["test-service"])
        supervisor.check_once()
        self.assertIs(supervisor.process, first)
        first.poll.return_value = 1
        supervisor.check_once()
        self.assertIs(supervisor.process, second)
        self.assertEqual(popen.call_count, 2)


if __name__ == "__main__":
    unittest.main()