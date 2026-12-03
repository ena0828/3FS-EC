import unittest
from uuid import UUID

from repair_feedback import PublicationFeedback, RepairBinding, RepairState


class PublicationTest(unittest.TestCase):
    def setUp(self):
        binding = RepairBinding(0, UUID(int=1), UUID(int=2))
        self.feedback = PublicationFeedback(binding)
        self.published = dict(operation=str(binding.operation), child=str(binding.child), error=0,
                              state=2, record_matches=True, revalidated=True)

    def test_partial_and_duplicate_observations_do_not_advance(self):
        for change in ({"error":2005}, {"record_matches":False}, {"revalidated":False}, {"state":1}):
            self.assertIsNone(self.feedback.observe(self.published | change))
            self.assertIsNone(self.feedback.terminal)
        self.assertEqual(self.feedback.observe(self.published), 0)
        self.assertIsNone(self.feedback.observe(self.published))
        self.assertIsNone(self.feedback.observe(self.published | {"state":1}))
        self.assertEqual(self.feedback.terminal, RepairState.PUBLISHED)

    def test_other_binding_and_corrupt_fields_are_rejected(self):
        for change in ({"operation":str(UUID(int=3))}, {"child":str(UUID(int=3))}, {"state":99},
                       {"state":True}, {"error":False}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.feedback.observe(self.published | change)
        self.assertIsNone(self.feedback.terminal)

    def test_abort_is_terminal_without_a_publication(self):
        self.assertIsNone(self.feedback.observe(self.published | {"state":3}))
        self.assertEqual(self.feedback.terminal, RepairState.ABORTED)
        with self.assertRaises(ValueError):
            self.feedback.observe(self.published)


if __name__=="__main__":
    unittest.main()
