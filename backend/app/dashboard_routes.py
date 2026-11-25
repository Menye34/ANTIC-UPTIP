"""Authenticated read-only Analyst Dashboard endpoint."""

from fastapi import APIRouter, Depends, Response
from sqlalchemy.orm import Session

from .assessment_routes import analyst
from .database import get_db
from .models import User
from .dashboard_schemas import DashboardResponse
from .dashboard_service import build_dashboard


router = APIRouter(
    prefix='/api/v1/analyst/dashboard',
    tags=['Analyst Dashboard'],
)


@router.get('', response_model=DashboardResponse)
def get_dashboard(
    response: Response,
    user: User = Depends(analyst),
    db: Session = Depends(get_db),
):
    """Return Dashboard information for the authenticated analyst."""

    response.headers['Cache-Control'] = 'no-store'

    return build_dashboard(db, user)
