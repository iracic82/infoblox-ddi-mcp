"""Next-available allocation must use the request form the Infoblox API accepts:
cidr/count as QUERY parameters, no request body (a body is refused with HTTP 400 "body is not allowed"),
and the comment stamped afterwards with a PATCH. Written as unittest so it runs under pytest or `python -m unittest`."""

import os
import unittest
from unittest.mock import patch

os.environ.setdefault("INFOBLOX_API_KEY", "test_key_for_ci")

from services.infoblox_client import InfobloxClient  # noqa: E402

BLOCK = "ipam/address_block/11111111-aaaa"


def _sub(n):
    return {"id": f"ipam/subnet/sub-{n}", "address": f"10.90.{n}.0", "comment": ""}


class AllocationFormTests(unittest.TestCase):
    def setUp(self):
        self.client = InfobloxClient()

    def _run(self, method, results, *args, side_effect=None, **kw):
        with patch.object(InfobloxClient, "_request") as req:
            req.side_effect = side_effect or [{"results": results}] + [{"result": {}}] * 10
            out = getattr(self.client, method)(BLOCK, *args, **kw)
        return out, req.call_args_list

    def test_subnet_sends_query_params_and_no_body(self):
        _, calls = self._run("allocate_next_available_subnet", [_sub(0)], 24)
        self.assertEqual(len(calls), 1)  # no comment given: just the allocation
        args, kwargs = calls[0]
        self.assertEqual(args[0], "POST")
        self.assertTrue(args[1].endswith("/ipam/address_block/11111111-aaaa/nextavailablesubnet"), args[1])
        self.assertEqual(kwargs, {"params": {"cidr": 24, "count": 1}})  # no json=, no data=

    def test_comment_is_stamped_with_a_patch_per_subnet(self):
        out, calls = self._run("allocate_next_available_subnet", [_sub(0), _sub(1)], 26, count=2, comment="req-7")
        self.assertEqual(calls[0][1], {"params": {"cidr": 26, "count": 2}})
        patches = [c for c in calls[1:]]
        self.assertEqual([c[0][0] for c in patches], ["PATCH", "PATCH"])
        self.assertTrue(patches[0][0][1].endswith("/ipam/subnet/sub-0"))
        self.assertTrue(patches[1][0][1].endswith("/ipam/subnet/sub-1"))
        self.assertTrue(all(c[1] == {"json": {"comment": "req-7"}} for c in patches))
        self.assertEqual([r["comment"] for r in out["results"]], ["req-7", "req-7"])
        self.assertNotIn("comment_errors", out)

    def test_failed_stamp_does_not_hide_the_allocation(self):
        def effects(method, endpoint, **kw):
            if method == "POST":
                return {"results": [_sub(0), _sub(1)]}
            if endpoint.endswith("sub-0"):
                raise RuntimeError("boom")
            return {"result": {}}

        with patch.object(InfobloxClient, "_request", side_effect=effects):
            out = self.client.allocate_next_available_subnet(BLOCK, 26, 2, comment="req-8")
        self.assertEqual(len(out["results"]), 2)  # both subnets still reported
        self.assertEqual([e["id"] for e in out["comment_errors"]], ["ipam/subnet/sub-0"])
        self.assertEqual(out["results"][1]["comment"], "req-8")  # the other one was stamped

    def test_failed_allocation_still_raises(self):
        with patch.object(InfobloxClient, "_request", side_effect=RuntimeError("400")):
            with self.assertRaises(RuntimeError):
                self.client.allocate_next_available_subnet(BLOCK, 24, 1, comment="x")

    def test_address_block_uses_the_same_form(self):
        blk = {"id": "ipam/address_block/blk-9", "address": "10.91.0.0", "comment": ""}
        out, calls = self._run("allocate_next_available_address_block", [blk], 20, comment="c")
        args, kwargs = calls[0]
        self.assertTrue(args[1].endswith("/nextavailableaddressblock"), args[1])
        self.assertEqual(kwargs, {"params": {"cidr": 20, "count": 1}})
        self.assertTrue(calls[1][0][1].endswith("/ipam/address_block/blk-9"))
        self.assertEqual(out["results"][0]["comment"], "c")


if __name__ == "__main__":
    unittest.main()
