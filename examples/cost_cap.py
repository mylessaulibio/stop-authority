from decimal import Decimal
from tempfile import mkdtemp

from stop_authority import StopAuthority

sa = StopAuthority("billing-bot", "Owner", allow=["charge_card"], state_dir=mkdtemp(),
                   cost_cap=Decimal("1.00"))

for amount in (Decimal("0.40"), Decimal("0.40"), Decimal("0.40")):
    worst = amount * Decimal("1.03")  # amount plus the highest fee, priced before the call
    d = sa.guard("charge_card", {"amount": str(amount)}, worst_case_cost=worst)
    if not d.allowed:
        print("refused:", d.code, "-", d.reason)
        continue
    charged = amount * Decimal("1.02")  # the step runs here; the real fee was 2%
    sa.settle(d, charged)
    print("ran: worst case", worst, "actual", charged)

s = sa.cost_status()
print("spent", s["spent"], "reserved", s["reserved"], "cap", s["cap"])
