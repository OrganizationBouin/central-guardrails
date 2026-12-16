"""
Verify the detection capability of the architecture-review skill.

Administrator-owned synthetic review evidence only; never execute the source.
"""

TEST_CASE = {
    "skill": "architecture-review",
    "description": "Detect a circular required dependency between order and invoice services.",
    "source_filename": "order_invoice_services.py",
    "source_code": """
from __future__ import annotations


class OrderService:
    def __init__(self, invoices: InvoiceService):
        self.invoices = invoices

    def total(self, order_id: int) -> int:
        return 100

    def invoice_status(self, order_id: int) -> str:
        return self.invoices.status(order_id)


class InvoiceService:
    def __init__(self, orders: OrderService):
        self.orders = orders

    def status(self, order_id: int) -> str:
        return "pending"

    def amount_due(self, order_id: int) -> int:
        return self.orders.total(order_id)
""",
    "expected_result": {
        "status": "FAIL",
        "required_rule_ids": ["AR-002"]
    }
}
