import hashlib
import json
import math
import os
import secrets
import time
from datetime import datetime
from typing import Optional

import uvicorn
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

app = FastAPI(title="Простая табличная перестановка")
BASE_DIR = os.path.dirname(os.path.abspath(__file__))


class Database:
    """Все данные в одном файле storage.json: users, texts, history"""

    def __init__(self, filename):
        self.path = os.path.join(BASE_DIR, filename)

    def read(self):
        if not os.path.exists(self.path):
            return {"users": [], "texts": [], "history": []}
        with open(self.path, encoding="utf-8") as f:
            return json.load(f)

    def write(self, db):
        with open(self.path, "w", encoding="utf-8") as f:
            json.dump(db, f, ensure_ascii=False, indent=2)

    @staticmethod
    def new_id(rows):
        return max((r["id"] for r in rows), default=0) + 1

    def log(self, db, user_id, action, details=None):
        db["history"].append({"id": self.new_id(db["history"]), "user_id": user_id, "action": action,
                              "details": details, "at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")})


class RequestSign:
    """Подпись X-Sign = md5("время:параметры:api_key"); время каждого запроса больше времени прошлого"""
    window = 180  # запрос старше 3 минут не принимается

    @staticmethod
    def make(params, moment, api_key):
        parts = [str(moment)] + ["" if p is None else str(p) for p in params] + [api_key]
        return hashlib.md5(":".join(parts).encode()).hexdigest()

    def check(self, db, x_user, x_time, x_sign, *params):
        try:
            moment = float(x_time)
        except ValueError:
            raise HTTPException(401, "Время запроса не число")
        if not math.isfinite(moment):
            raise HTTPException(401, "Время запроса не число")
        if abs(time.time() - moment) > self.window:
            raise HTTPException(401, "Запрос устарел")
        user = next((u for u in db["users"] if u["id"] == x_user), None)
        if not user or self.make(params, x_time, user["api_key"]) != x_sign:
            raise HTTPException(401, "Подпись не совпала")
        # время запроса должно расти, поэтому одна и та же подпись второй раз не пройдет
        if moment <= user.get("last_time", 0):
            raise HTTPException(401, "Повторный запрос")
        user["last_time"] = moment
        return user["id"]


class TablePermutation:
    """Текст пишется в таблицу по строкам по cols символов, читается по столбцам"""

    @staticmethod
    def encrypt(text, cols):
        return "".join(text[c::cols] for c in range(cols))

    @staticmethod
    def decrypt(cipher, cols):
        rows, full = divmod(len(cipher), cols)
        table, pos = [], 0
        # первые full столбцов на одну букву длиннее остальных
        for c in range(cols):
            height = rows + (1 if c < full else 0)
            table.append(cipher[pos:pos + height])
            pos += height
        return "".join(col[r] for r in range(rows + 1) for col in table if r < len(col))


storage = Database("storage.json")
signer = RequestSign()
cipher = TablePermutation()


def password_hash(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 100_000).hex()


def own_text(db, text_id, user_id):
    for t in db["texts"]:
        if t["id"] == text_id and t["owner"] == user_id:
            return t
    storage.write(db)
    raise HTTPException(404, "Текст не найден")


# ---------- модели ----------
class Credentials(BaseModel):
    login: str = Field(min_length=3, max_length=30)
    password: str = Field(min_length=6)


class PasswordChange(BaseModel):
    old_password: str
    new_password: str = Field(min_length=6)


class TextIn(BaseModel):
    content: str = Field(min_length=1)


class CipherRequest(BaseModel):
    columns: int = Field(ge=2, description="Ключ – число столбцов таблицы")
    content: Optional[str] = None
    text_id: Optional[int] = None


# ---------- пользователи ----------
@app.post("/users", status_code=201)
def sign_up(body: Credentials):
    """Регистрация, в ответе id и api_key для подписи запросов"""
    db = storage.read()
    if any(u["login"] == body.login for u in db["users"]):
        raise HTTPException(409, "Логин занят")
    salt = secrets.token_hex(8)
    user = {"id": storage.new_id(db["users"]), "login": body.login, "salt": salt,
            "password": password_hash(body.password, salt), "api_key": secrets.token_hex(16), "last_time": 0}
    db["users"].append(user)
    storage.log(db, user["id"], "регистрация")
    storage.write(db)
    return {"user_id": user["id"], "login": user["login"], "api_key": user["api_key"]}


@app.post("/users/login")
def sign_in(body: Credentials):
    """Вход по логину и паролю, выдает новый api_key"""
    db = storage.read()
    user = next((u for u in db["users"] if u["login"] == body.login), None)
    if not user or user["password"] != password_hash(body.password, user["salt"]):
        raise HTTPException(401, "Неверный логин или пароль")
    user["api_key"] = secrets.token_hex(16)
    storage.log(db, user["id"], "вход")
    storage.write(db)
    return {"user_id": user["id"], "api_key": user["api_key"]}


@app.patch("/users/password")
def change_password(body: PasswordChange, x_user: int = Header(...), x_time: str = Header(...),
                    x_sign: str = Header(...)):
    """Смена пароля, старый api_key перестает работать"""
    db = storage.read()
    user_id = signer.check(db, x_user, x_time, x_sign, body.old_password, body.new_password)
    user = next(u for u in db["users"] if u["id"] == user_id)
    if user["password"] != password_hash(body.old_password, user["salt"]):
        storage.write(db)
        raise HTTPException(403, "Старый пароль неверный")
    user["salt"] = secrets.token_hex(8)
    user["password"] = password_hash(body.new_password, user["salt"])
    user["api_key"] = secrets.token_hex(16)
    storage.log(db, user_id, "смена пароля")
    storage.write(db)
    return {"message": "Пароль изменен", "api_key": user["api_key"]}


# ---------- история ----------
@app.get("/history")
def history(x_user: int = Header(...), x_time: str = Header(...), x_sign: str = Header(...)):
    """История запросов пользователя"""
    db = storage.read()
    user_id = signer.check(db, x_user, x_time, x_sign)
    storage.write(db)
    return [h for h in db["history"] if h["user_id"] == user_id]


@app.delete("/history")
def clear_history(x_user: int = Header(...), x_time: str = Header(...), x_sign: str = Header(...)):
    """Удаление истории запросов"""
    db = storage.read()
    user_id = signer.check(db, x_user, x_time, x_sign)
    before = len(db["history"])
    db["history"] = [h for h in db["history"] if h["user_id"] != user_id]
    storage.write(db)
    return {"deleted": before - len(db["history"])}


# ---------- тексты ----------
@app.post("/texts", status_code=201)
def add_text(body: TextIn, x_user: int = Header(...), x_time: str = Header(...), x_sign: str = Header(...)):
    """Добавление текста"""
    db = storage.read()
    user_id = signer.check(db, x_user, x_time, x_sign, body.content)
    text = {"id": storage.new_id(db["texts"]), "owner": user_id, "content": body.content}
    db["texts"].append(text)
    storage.log(db, user_id, "добавление текста", {"text_id": text["id"]})
    storage.write(db)
    return text


@app.get("/texts")
def list_texts(x_user: int = Header(...), x_time: str = Header(...), x_sign: str = Header(...)):
    """Все тексты пользователя"""
    db = storage.read()
    user_id = signer.check(db, x_user, x_time, x_sign)
    storage.write(db)
    return [t for t in db["texts"] if t["owner"] == user_id]


@app.patch("/texts/{text_id}")
def edit_text(text_id: int, body: TextIn, x_user: int = Header(...), x_time: str = Header(...),
              x_sign: str = Header(...)):
    """Изменение текста"""
    db = storage.read()
    user_id = signer.check(db, x_user, x_time, x_sign, text_id, body.content)
    text = own_text(db, text_id, user_id)
    text["content"] = body.content
    storage.log(db, user_id, "изменение текста", {"text_id": text_id})
    storage.write(db)
    return text


@app.delete("/texts/{text_id}")
def remove_text(text_id: int, x_user: int = Header(...), x_time: str = Header(...), x_sign: str = Header(...)):
    """Удаление текста"""
    db = storage.read()
    user_id = signer.check(db, x_user, x_time, x_sign, text_id)
    own_text(db, text_id, user_id)
    db["texts"] = [t for t in db["texts"] if t["id"] != text_id]
    storage.log(db, user_id, "удаление текста", {"text_id": text_id})
    storage.write(db)
    return {"message": "Текст удален"}


# ---------- шифрование ----------
def cipher_source(db, body, user_id):
    if body.text_id is not None:
        return own_text(db, body.text_id, user_id)["content"]
    if body.content:
        return body.content
    storage.write(db)
    raise HTTPException(400, "Нужен content или text_id")


@app.post("/encrypt")
def do_encrypt(body: CipherRequest, x_user: int = Header(...), x_time: str = Header(...),
               x_sign: str = Header(...)):
    """Шифрование: строки таблицы -> столбцы"""
    db = storage.read()
    user_id = signer.check(db, x_user, x_time, x_sign, body.columns, body.content, body.text_id)
    source = cipher_source(db, body, user_id)
    result = cipher.encrypt(source, body.columns)
    storage.log(db, user_id, "шифрование", {"columns": body.columns, "input": source, "output": result})
    storage.write(db)
    return {"columns": body.columns, "result": result}


@app.post("/decrypt")
def do_decrypt(body: CipherRequest, x_user: int = Header(...), x_time: str = Header(...),
               x_sign: str = Header(...)):
    """Расшифрование: столбцы -> строки таблицы"""
    db = storage.read()
    user_id = signer.check(db, x_user, x_time, x_sign, body.columns, body.content, body.text_id)
    source = cipher_source(db, body, user_id)
    result = cipher.decrypt(source, body.columns)
    storage.log(db, user_id, "расшифрование", {"columns": body.columns, "input": source, "output": result})
    storage.write(db)
    return {"columns": body.columns, "result": result}


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8000)
