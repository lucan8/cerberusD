
import unittest, struct, main
import numpy as np 
class testEvent(unittest.TestCase):
    def test_standard_input(self):
        event = main.Event()
        values = list(range(4, 23))

        data = struct.pack("=" + "Q" * 19, *values)
        event.from_bytes(data)

        self.assertEqual(event.pid, 22)
        expected_features = values[:18]
        np.testing.assert_array_equal(event.features, expected_features)

    def test_invalid_buffer(self):
        event = main.Event()
        bad_data = b"\x00" * 8

        with self.assertRaises(struct.error):
            event.from_bytes(bad_data)
    
    def test_command_invariance(self):
        event = main.Event()
        values = list(range(4, 23))
        data = struct.pack("=" + "Q" * 19, *values)

        event.from_bytes(data)
        self.assertEqual(event.cmd, "sigma")
    
    def test_large_integers(self):
        event = main.Event()
        max_integer = 2**64 - 1
        values = [max_integer] * 19
        
        data = struct.pack("=" + "Q" * 19, *values)
        event.from_bytes(data)
        self.assertEqual(event.pid, max_integer)
        self.assertTrue(np.all(event.features == np.float32(max_integer)))