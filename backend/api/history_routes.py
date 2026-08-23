"""
CIPHER — History API Routes
"""

from fastapi import APIRouter, status
from typing import Dict, Any, List
from src.database import get_summary_analytics, clear_all_history

router = APIRouter(prefix="/api/history", tags=["History & Analytics"])

@router.get("", response_model=Dict[str, Any])
async def get_history():
    analytics = get_summary_analytics()
    return {
        "status": "success",
        "history": analytics.get("recent_analyses", []),
        "total_scans": analytics.get("total_scans", 0),
        "risk_breakdown": analytics.get("category_distribution", {})
    }

@router.delete("", response_model=Dict[str, Any])
async def clear_history():
    clear_all_history()
    return {
        "status": "success",
        "message": "Verification history cleared successfully."
    }
