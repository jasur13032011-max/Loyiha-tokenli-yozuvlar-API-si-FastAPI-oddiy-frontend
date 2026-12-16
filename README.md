# Loyiha-tokenli-yozuvlar-API-si-FastAPI-oddiy-frontend
Quyida **vazifalar (`tasks`)** mavzusida FastAPI backend, oddiy HTML/JavaScript frontend va `pytest` testlari keltirilgan. Kod zamonaviy FastAPI, SQLAlchemy 2.x, Pydantic v2 va `bcrypt` kutubxonalariga moslangan.

---

### Loyiha tuzilmasi

```text
task_api/
├── app/
│   ├── __init__.py
│   ├── auth.py
│   ├── database.py
│   ├── main.py
│   ├── models.py
│   └── schemas.py
├── frontend/
│   └── index.html
├── tests/
│   └── test_api.py
└── requirements.txt

```

### `requirements.txt`

```text
fastapi>=0.115.0
uvicorn[standard]>=0.30.0
sqlalchemy>=2.0.30
pydantic>=2.7.0
python-jose[cryptography]>=3.3.0
bcrypt>=4.1.0
python-multipart>=0.0.9
pytest>=8.0.0
httpx>=0.27.0

```

---

### 1. Baza va modellar (`app/database.py`, `app/models.py`, `app/schemas.py`)

#### `app/database.py`

```python
from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker

SQLALCHEMY_DATABASE_URL = "sqlite:///./tasks.db"

engine = create_engine(
    SQLALCHEMY_DATABASE_URL,
    connect_args={"check_same_thread": False},
)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

```

#### `app/models.py`

```python
from sqlalchemy import Boolean, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.database import Base


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    username: Mapped[str] = mapped_column(String(50), unique=True, index=True, nullable=False)
    hashed_password: Mapped[str] = mapped_column(String(255), nullable=False)
    is_admin: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    tasks: Mapped[list["Task"]] = relationship("Task", back_populates="owner", cascade="all, delete-orphan")


class Task(Base):
    __tablename__ = "tasks"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    title: Mapped[str] = mapped_column(String(120), nullable=False)
    description: Mapped[str | None] = mapped_column(String(500), nullable=True)
    owner_id: Mapped[int] = mapped_column(Integer, ForeignKey("users.id"), nullable=False)

    owner: Mapped["User"] = relationship("User", back_populates="tasks")

```

#### `app/schemas.py`

```python
from typing import Annotated
from pydantic import BaseModel, ConfigDict, Field, StringConstraints

UsernameStr = Annotated[
    str,
    StringConstraints(min_length=3, max_length=50, pattern=r"^[a-zA-Z0-9_]+$"),
]
TitleStr = Annotated[
    str,
    StringConstraints(min_length=1, max_length=120, strip_whitespace=True),
]
DescriptionStr = Annotated[
    str,
    StringConstraints(max_length=500, strip_whitespace=True),
]


class UserCreate(BaseModel):
    username: UsernameStr
    password: str = Field(min_length=6, max_length=128)
    is_admin: bool = False


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    username: str
    is_admin: bool


class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"


class TaskCreate(BaseModel):
    title: TitleStr
    description: DescriptionStr | None = None


class TaskOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    title: str
    description: str | None
    owner_id: int

```

---

### 2. Autentifikatsiya va avtorizatsiya (`app/auth.py`)

```python
from datetime import datetime, timedelta, timezone
import bcrypt
from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from jose import JWTError, jwt
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import User

SECRET_KEY = "change-this-secret-key-in-production"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/token")


def hash_password(plain_password: str) -> str:
    salt = bcrypt.gensalt()
    return bcrypt.hashpw(plain_password.encode("utf-8"), salt).decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    return bcrypt.checkpw(plain_password.encode("utf-8"), hashed_password.encode("utf-8"))


def create_access_token(data: dict, expires_delta: timedelta | None = None) -> str:
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + (
        expires_delta or timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    )
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)


def get_current_user(
    token: str = Depends(oauth2_scheme),
    db: Session = Depends(get_db),
) -> User:
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Token yaroqsiz yoki muddati o'tgan",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str | None = payload.get("sub")
        if not username:
            raise credentials_exception
    except JWTError:
        raise credentials_exception

    user = db.query(User).filter(User.username == username).first()
    if user is None:
        raise credentials_exception
    return user


def require_admin(current_user: User = Depends(get_current_user)) -> User:
    if not current_user.is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Faqat adminlar uchun ruxsat etilgan",
        )
    return current_user

```

---

### 3. FastAPI Endpoint'lar va CORS (`app/main.py`)

```python
from fastapi import Depends, FastAPI, HTTPException, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy.orm import Session

from app.auth import (
    create_access_token,
    get_current_user,
    hash_password,
    require_admin,
    verify_password,
)
from app.database import Base, engine, get_db
from app.models import Task, User
from app.schemas import TaskCreate, TaskOut, Token, UserCreate, UserOut

Base.metadata.create_all(bind=engine)

app = FastAPI(title="Vazifalar API (Tokenli)")

ALLOWED_FRONTEND_ORIGINS = [
    "http://localhost:5500",
    "http://127.0.0.1:5500",
    "http://localhost:3000",
    "http://127.0.0.1:3000",
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_FRONTEND_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)


@app.post("/register", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def register(user_in: UserCreate, db: Session = Depends(get_db)):
    existing = db.query(User).filter(User.username == user_in.username).first()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Bu foydalanuvchi nomi allaqachon band",
        )

    user = User(
        username=user_in.username,
        hashed_password=hash_password(user_in.password),
        is_admin=user_in.is_admin,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


@app.post("/token", response_model=Token)
def login_for_access_token(
    form_data: OAuth2PasswordRequestForm = Depends(),
    db: Session = Depends(get_db),
):
    user = db.query(User).filter(User.username == form_data.username).first()
    if not user or not verify_password(form_data.password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Login yoki parol noto'g'ri",
            headers={"WWW-Authenticate": "Bearer"},
        )

    access_token = create_access_token(data={"sub": user.username, "is_admin": user.is_admin})
    return Token(access_token=access_token, token_type="bearer")


@app.post("/tasks", response_model=TaskOut, status_code=status.HTTP_201_CREATED)
def create_task(
    task_in: TaskCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    task = Task(
        title=task_in.title,
        description=task_in.description,
        owner_id=current_user.id,
    )
    db.add(task)
    db.commit()
    db.refresh(task)
    return task


@app.get("/tasks", response_model=list[TaskOut])
def list_tasks(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return db.query(Task).filter(Task.owner_id == current_user.id).all()


@app.delete("/tasks/{task_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_task(
    task_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    task = db.query(Task).filter(Task.id == task_id).first()
    if not task:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Vazifa topilmadi")

    if task.owner_id != current_user.id and not current_user.is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Faqat o'z vazifangizni o'chira olasiz",
        )

    db.delete(task)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@app.get("/admin/tasks", response_model=list[TaskOut])
def admin_list_all_tasks(
    db: Session = Depends(get_db),
    _: User = Depends(require_admin),
):
    return db.query(Task).all()

```

---

### 4. Oddiy HTML/JavaScript Frontend (`frontend/index.html`)

Frontend `[http://127.0.0.1:5500](http://127.0.0.1:5500)` portida ishga tushirilganda CORS ro'yxatiga mos keladi, `localStorage`da `access_token` saqlaydi va `Authorization: Bearer <token>` sarlavhasi bilan `fetch` orqali so'rov yuboradi.

```html
<!DOCTYPE html>
<html lang="uz">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Vazifalar — Login va Ro'yxat</title>
  <style>
    body { font-family: Arial, sans-serif; max-width: 640px; margin: 40px auto; padding: 0 16px; }
    .box { border: 1px solid #ddd; border-radius: 8px; padding: 16px; margin-bottom: 20px; }
    input, button { padding: 8px 10px; margin: 4px 0; }
    input { width: 100%; box-sizing: border-box; }
    button { cursor: pointer; }
    ul { padding-left: 20px; }
    li { margin-bottom: 8px; }
    .error { color: #b91c1c; }
    .hidden { display: none; }
  </style>
</head>
<body>
  <h1>Vazifalar paneli</h1>
  <p id="status" class="error"></p>

  <div id="login-box" class="box">
    <h2>Kirish</h2>
    <form id="login-form">
      <label>Foydalanuvchi nomi</label>
      <input type="text" id="username" required />
      <label>Parol</label>
      <input type="password" id="password" required />
      <button type="submit">Kirish</button>
    </form>
  </div>

  <div id="app-box" class="box hidden">
    <div style="display:flex; justify-content:space-between; align-items:center;">
      <h2>Mening vazifalarim</h2>
      <button id="logout-btn" type="button">Chiqish</button>
    </div>

    <form id="task-form">
      <input type="text" id="task-title" placeholder="Yangi vazifa sarlavhasi" required />
      <input type="text" id="task-desc" placeholder="Izoh (ixtiyoriy)" />
      <button type="submit">Qo'shish</button>
    </form>

    <ul id="task-list"></ul>
  </div>

  <script>
    const API_URL = "http://127.0.0.1:8000";
    const TOKEN_KEY = "task_api_token";

    const statusEl = document.getElementById("status");
    const loginBox = document.getElementById("login-box");
    const appBox = document.getElementById("app-box");
    const loginForm = document.getElementById("login-form");
    const taskForm = document.getElementById("task-form");
    const taskList = document.getElementById("task-list");
    const logoutBtn = document.getElementById("logout-btn");

    function setError(msg = "") {
      statusEl.textContent = msg;
    }

    function getToken() {
      return localStorage.getItem(TOKEN_KEY);
    }

    function setToken(token) {
      localStorage.setItem(TOKEN_KEY, token);
    }

    function clearToken() {
      localStorage.removeItem(TOKEN_KEY);
    }

    function updateView() {
      const hasToken = Boolean(getToken());
      loginBox.classList.toggle("hidden", hasToken);
      appBox.classList.toggle("hidden", !hasToken);
    }

    async function authFetch(path, options = {}) {
      const token = getToken();
      const headers = {
        ...(options.headers || {}),
        Authorization: `Bearer ${token}`,
      };
      const res = await fetch(`${API_URL}${path}`, { ...options, headers });
      if (res.status === 401) {
        clearToken();
        updateView();
        throw new Error("Sessiya tugadi, qayta kiring.");
      }
      return res;
    }

    async function loadTasks() {
      setError("");
      const res = await authFetch("/tasks");
      if (!res.ok) {
        setError("Vazifalarni yuklashda xatolik.");
        return;
      }
      const tasks = await res.json();
      taskList.innerHTML = "";
      for (const t of tasks) {
        const li = document.createElement("li");
        li.textContent = `${t.title}${t.description ? " — " + t.description : ""} `;

        const delBtn = document.createElement("button");
        delBtn.textContent = "O'chirish";
        delBtn.type = "button";
        delBtn.onclick = () => deleteTask(t.id);

        li.appendChild(delBtn);
        taskList.appendChild(li);
      }
    }

    async function deleteTask(id) {
      setError("");
      const res = await authFetch(`/tasks/${id}`, { method: "DELETE" });
      if (!res.ok) {
        setError("O'chirishda xatolik.");
        return;
      }
      await loadTasks();
    }

    loginForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      setError("");

      const body = new URLSearchParams();
      body.append("username", document.getElementById("username").value.trim());
      body.append("password", document.getElementById("password").value);

      const res = await fetch(`${API_URL}/token`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body,
      });

      if (!res.ok) {
        setError("Login yoki parol noto'g'ri.");
        return;
      }

      const data = await res.json();
      setToken(data.access_token);
      loginForm.reset();
      updateView();
      await loadTasks();
    });

    taskForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      setError("");

      const title = document.getElementById("task-title").value.trim();
      const description = document.getElementById("task-desc").value.trim() || null;

      const res = await authFetch("/tasks", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ title, description }),
      });

      if (!res.ok) {
        setError("Vazifa qo'shilmadi. Ma'lumotlarni tekshiring.");
        return;
      }

      taskForm.reset();
      await loadTasks();
    });

    logoutBtn.addEventListener("click", () => {
      clearToken();
      taskList.innerHTML = "";
      updateView();
    });

    updateView();
    if (getToken()) {
      loadTasks().catch((err) => setError(err.message));
    }
  </script>
</body>
</html>

```

---

### 5. `pytest` testlari (`tests/test_api.py`)

`TestClient` va `app.dependency_overrides[get_db]` yordamida izolyatsiyalangan SQLite test bazasi ishlatiladi:

```python
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database import Base, get_db
from app.main import app

TEST_ENGINE = create_engine(
    "sqlite://",
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)
TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=TEST_ENGINE)


@pytest.fixture(autouse=True)
def setup_test_db():
    Base.metadata.create_all(bind=TEST_ENGINE)

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    yield
    app.dependency_overrides.clear()
    Base.metadata.drop_all(bind=TEST_ENGINE)


client = TestClient(app)


def register_and_login(username: str, password: str, is_admin: bool = False) -> str:
    reg_res = client.post(
        "/register",
        json={"username": username, "password": password, "is_admin": is_admin},
    )
    assert reg_res.status_code == 201

    tok_res = client.post(
        "/token",
        data={"username": username, "password": password},
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    assert tok_res.status_code == 200
    return tok_res.json()["access_token"]


def test_register_login_create_and_list_own_tasks():
    token_a = register_and_login("alice", "secret123", is_admin=False)
    token_b = register_and_login("bob", "secret123", is_admin=False)

    res_a = client.post(
        "/tasks",
        json={"title": "Hisobot tayyorlash", "description": "Haftalik hisobot"},
        headers={"Authorization": f"Bearer {token_a}"},
    )
    assert res_a.status_code == 201

    res_b = client.post(
        "/tasks",
        json={"title": "Xarid qilish"},
        headers={"Authorization": f"Bearer {token_b}"},
    )
    assert res_b.status_code == 201

    list_a = client.get("/tasks", headers={"Authorization": f"Bearer {token_a}"})
    assert list_a.status_code == 200
    tasks_a = list_a.json()
    assert len(tasks_a) == 1
    assert tasks_a[0]["title"] == "Hisobot tayyorlash"


def test_cannot_delete_another_users_task_returns_403():
    token_a = register_and_login("alice", "secret123", is_admin=False)
    token_b = register_and_login("bob", "secret123", is_admin=False)

    created = client.post(
        "/tasks",
        json={"title": "Alice vazifasi"},
        headers={"Authorization": f"Bearer {token_a}"},
    )
    task_id = created.json()["id"]

    del_res = client.delete(f"/tasks/{task_id}", headers={"Authorization": f"Bearer {token_b}"})
    assert del_res.status_code == 403


def test_admin_endpoint_access_and_restriction():
    token_user = register_and_login("user1", "secret123", is_admin=False)
    token_admin = register_and_login("admin1", "adminpass123", is_admin=True)

    client.post(
        "/tasks",
        json={"title": "Foydalanuvchi vazifasi"},
        headers={"Authorization": f"Bearer {token_user}"},
    )

    forbidden_res = client.get("/admin/tasks", headers={"Authorization": f"Bearer {token_user}"})
    assert forbidden_res.status_code == 403

    admin_res = client.get("/admin/tasks", headers={"Authorization": f"Bearer {token_admin}"})
    assert admin_res.status_code == 200
    assert len(admin_res.json()) == 1


def test_validation_constraint_rejects_blank_title():
    token_a = register_and_login("alice", "secret123", is_admin=False)
    res = client.post(
        "/tasks",
        json={"title": "   "},
        headers={"Authorization": f"Bearer {token_a}"},
    )
    assert res.status_code == 422

```

---

### Ishga tushirish

```bash
pip install -r requirements.txt

# 1. Backend (8000-port)
uvicorn app.main:app --reload --port 8000

# 2. Frontend (alohida terminalda, 5500-port)
python -m http.server 5500 --directory frontend

# 3. Testlar
pytest -v

```
