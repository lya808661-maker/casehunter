from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from sqlalchemy.orm import Session
from app.core.security import create_access_token, decode_access_token, hash_password, verify_password
from app.db.session import get_db
from app.models.models import User
from app.schemas.schemas import TokenResponse

router = APIRouter(prefix="/auth", tags=["Authentication"])
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login")


def ensure_default_admin(db: Session) -> None:
  admin = db.query(User).filter(User.username == "admin").first()
  if not admin:
    admin = User(
        username="admin",
        full_name="Lead Forensic Admin",
        role="admin",
        hashed_password=hash_password("Admin@123"),
        is_active=True,
    )
    db.add(admin)
    db.commit()


def ensure_default_investigator(db: Session) -> None:
  investigator = db.query(User).filter(User.username == "investigator").first()
  if not investigator:
    investigator = User(
        username="investigator",
        full_name="Digital Forensic Investigator",
        role="investigator",
        hashed_password=hash_password("Investigator@123"),
        is_active=True,
    )
    db.add(investigator)
    db.commit()


def get_current_user(
    token: str = Depends(oauth2_scheme),
    db: Session = Depends(get_db),
) -> User:
  payload = decode_access_token(token)
  if not payload or "sub" not in payload:
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or expired authentication token",
    )
  user = (
      db.query(User)
      .filter(User.username == payload["sub"], User.is_active == True)
      .first()
  )
  if not user:
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="User not found or inactive",
    )
  return user


def require_role(*allowed_roles: str):
  def role_checker(current_user: User = Depends(get_current_user)) -> User:
    if current_user.role not in allowed_roles:
      raise HTTPException(
          status_code=status.HTTP_403_FORBIDDEN,
          detail=f"Access denied: requires role in {allowed_roles}",
      )
    return current_user

  return role_checker


require_admin = require_role("admin")


@router.post("/login", response_model=TokenResponse)
def login(
    form_data: OAuth2PasswordRequestForm = Depends(),
    db: Session = Depends(get_db),
):
  ensure_default_admin(db)
  ensure_default_investigator(db)
  user = db.query(User).filter(User.username == form_data.username).first()
  if not user or not verify_password(form_data.password, user.hashed_password):
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Incorrect username or password",
    )

  token = create_access_token({"sub": user.username, "role": user.role})
  return TokenResponse(
      access_token=token,
      role=user.role,
      username=user.username,
  )