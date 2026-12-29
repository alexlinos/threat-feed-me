"""Quick Block endpoints: check a paste, block it, list and remove entries.

The rules live in quick_block.py. Every write runs them again on the server;
the check call only tells the dialog what the write would do."""
from fastapi import APIRouter, Depends, HTTPException, Path

from threatfeedme import core, quick_block
from threatfeedme.auth import csrf_check, require_auth
from threatfeedme.schemas import QuickBlockCheckRequest, QuickBlockRequest

router = APIRouter()


def _changed() -> dict:
    """After a change: start the pushes. The list URLs need nothing, they
    read the table (Database.serve_fingerprint moves with it)."""
    return {"push": quick_block.push_async(core.db, core.config),
            "connected": quick_block.connected(core.db, core.config)}


@router.get("/api/quick-block")
def list_entries(_=Depends(require_auth)):
    return quick_block.listing(core.db)


@router.post("/api/quick-block/check")
def check_paste(request: QuickBlockCheckRequest, _=Depends(require_auth),
                _csrf=Depends(csrf_check)):
    return quick_block.check(core.db, core.SAFETY, request.text)


@router.post("/api/quick-block")
def add_entries(request: QuickBlockRequest, _=Depends(require_auth),
                _csrf=Depends(csrf_check)):
    try:
        result = quick_block.add(core.db, core.SAFETY, request.text,
                                 note=request.note, expires=request.expires)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    if not result["added"] and result["extended"]:
        # Same addresses on the lists as before: nothing to push.
        return {**result, "push": 0, "connected": []}
    if not result["added"] and result["already"]:
        raise HTTPException(status_code=400, detail="Already blocked for at least that long")
    if not result["added"]:
        raise HTTPException(status_code=400, detail="Nothing in that paste can be blocked")
    return {**result, **_changed()}


@router.get("/api/quick-block/push/{ticket}")
def push_status(ticket: int, _=Depends(require_auth)):
    return quick_block.push_status(ticket)


@router.delete("/api/quick-block/{entry_id}")
def remove_entry(entry_id: int = Path(ge=1, le=2**63 - 1), _=Depends(require_auth), _csrf=Depends(csrf_check)):
    if not quick_block.remove(core.db, entry_id):
        raise HTTPException(status_code=404, detail="Entry not found")
    return {"removed": 1, **_changed()}


@router.delete("/api/quick-block")
def remove_all(_=Depends(require_auth), _csrf=Depends(csrf_check)):
    removed = quick_block.remove(core.db)
    return {"removed": removed, **(_changed() if removed else {"push": 0, "connected": []})}
