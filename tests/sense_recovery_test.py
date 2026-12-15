"""Exercise restoration without hardware or real credentials."""
import asyncio
from contextlib import redirect_stdout
import io
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from sense_admin import recover
from custom_components.sense_access.controller import Controller


class Memory(Controller):
    def __init__(self):
        self.entries = {}
        self.calls = []

    async def request(self, operation, name, digits, blocked):
        self.calls.append((operation, name, blocked))
        if operation == "verify":
            return "verified" if self.entries.get(name) == (digits, blocked) else "refused"
        if operation == "absent":
            return "verified" if name not in self.entries else "refused"
        if operation == "revoke":
            self.entries.pop(name)
        else:
            self.entries[name] = digits, blocked
        return "accepted"


async def test():
    board = Memory()
    rows = [dict(name=f"Guest {i}",code=f"{i:04}",enabled=i!=0) for i in range(11)]
    stream = io.StringIO()
    with redirect_stdout(stream):
        await recover(board, rows, True)
        await recover(board, rows, False)
    assert all(row["code"] not in stream.getvalue() for row in rows)
    assert len(board.entries)==11 and sum(not b for _, b in board.entries.values())==10
    assert board.calls[0]==("add","Guest 1",False)
    assert all(b for _,n,b in board.calls if n=="Guest 0")
    for op in ["disable","enable","revoke"]:
        assert await board.change(op,"Guest 1","0001")=="verified"
    assert "Guest 1" not in board.entries
    board.entries["Guest 2"]=("0002",True)
    board.calls.clear()
    try:
        await recover(board, rows[2:], False)
    except RuntimeError:
        assert len(board.calls)==1
    else:
        raise AssertionError("Missed a disabled-state mismatch")
    print("PASS: restore, read-back, disabled on creation, enable, disable, revoke, stop on mismatch")


asyncio.run(test())
