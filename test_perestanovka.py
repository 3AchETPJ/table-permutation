"""Автотесты API «Простая табличная перестановка» (perestanovka.py). Запуск: python -m pytest -v test_perestanovka.py"""
import hashlib
import importlib.util
import pathlib
import time

import pytest
from fastapi.testclient import TestClient

spec = importlib.util.spec_from_file_location("perestanovka", pathlib.Path(__file__).with_name("perestanovka.py"))
app_module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(app_module)

last = [0.0]


@pytest.fixture
def api(tmp_path, monkeypatch):
    db = app_module.Database("storage.json")
    db.path = str(tmp_path / "storage.json")
    monkeypatch.setattr(app_module, "storage", db)
    return TestClient(app_module.app)


def sign(user, params=(), shift=0):
    """Заголовки X-User, X-Time, X-Sign; время каждый раз больше прошлого, как требует сервер"""
    moment = max(time.time(), last[0] + 0.001)
    last[0] = moment
    x_time = str(round(moment + shift, 3))
    return {"X-User": str(user["user_id"]), "X-Time": x_time,
            "X-Sign": app_module.RequestSign.make(params, x_time, user["api_key"])}


def new_user(api, login="user_a", password="secret1"):
    return api.post("/users", json={"login": login, "password": password}).json()


def add(api, user, content="ТАБЛИЦА"):
    return api.post("/texts", json={"content": content}, headers=sign(user, [content]))


def crypt(api, user, path, columns, content=None, text_id=None):
    body = {"columns": columns, "content": content, "text_id": text_id}
    return api.post(path, json=body, headers=sign(user, [columns, content, text_id]))


# ---------- пользователи ----------
def test_sign_up(api):
    r = api.post("/users", json={"login": "user_a", "password": "secret1"})
    assert r.status_code == 201
    assert r.json()["user_id"] == 1
    assert len(r.json()["api_key"]) == 32


def test_sign_up_busy_login(api):
    new_user(api)
    r = api.post("/users", json={"login": "user_a", "password": "other99"})
    assert r.status_code == 409
    assert r.json()["detail"] == "Логин занят"


@pytest.mark.parametrize("login, password", [("ab", "secret1"), ("user_a", "12345")])
def test_sign_up_bad_data(api, login, password):
    assert api.post("/users", json={"login": login, "password": password}).status_code == 422


def test_sign_in_new_key(api):
    old = new_user(api)
    r = api.post("/users/login", json={"login": "user_a", "password": "secret1"})
    assert r.status_code == 200
    assert r.json()["api_key"] != old["api_key"]
    # старый ключ после входа уже не подходит
    assert api.get("/history", headers=sign(old)).status_code == 401


def test_sign_in_wrong_password(api):
    new_user(api)
    r = api.post("/users/login", json={"login": "user_a", "password": "wrong11"})
    assert r.status_code == 401


def test_change_password(api):
    user = new_user(api)
    r = api.patch("/users/password", json={"old_password": "secret1", "new_password": "secret9"},
                  headers=sign(user, ["secret1", "secret9"]))
    assert r.status_code == 200
    assert api.post("/users/login", json={"login": "user_a", "password": "secret1"}).status_code == 401
    assert api.post("/users/login", json={"login": "user_a", "password": "secret9"}).status_code == 200


def test_change_password_wrong_old(api):
    user = new_user(api)
    r = api.patch("/users/password", json={"old_password": "wrong11", "new_password": "secret9"},
                  headers=sign(user, ["wrong11", "secret9"]))
    assert r.status_code == 403


# ---------- тексты ----------
def test_add_text(api):
    user = new_user(api)
    r = add(api, user)
    assert r.status_code == 201
    assert r.json() == {"id": 1, "owner": 1, "content": "ТАБЛИЦА"}


def test_add_empty_text(api):
    user = new_user(api)
    r = api.post("/texts", json={"content": ""}, headers=sign(user, [""]))
    assert r.status_code == 422


def test_list_texts(api):
    user = new_user(api)
    add(api, user, "первый")
    add(api, user, "второй")
    r = api.get("/texts", headers=sign(user))
    assert [t["content"] for t in r.json()] == ["первый", "второй"]


def test_edit_text(api):
    user = new_user(api)
    add(api, user)
    r = api.patch("/texts/1", json={"content": "ПЕРЕСТАНОВКА"}, headers=sign(user, [1, "ПЕРЕСТАНОВКА"]))
    assert r.status_code == 200
    assert r.json()["content"] == "ПЕРЕСТАНОВКА"


def test_delete_text(api):
    user = new_user(api)
    add(api, user)
    assert api.delete("/texts/1", headers=sign(user, [1])).status_code == 200
    assert api.get("/texts", headers=sign(user)).json() == []
    assert api.delete("/texts/1", headers=sign(user, [1])).status_code == 404


def test_other_user_text(api):
    user_a = new_user(api)
    user_b = new_user(api, "user_b")
    add(api, user_a)
    assert api.get("/texts", headers=sign(user_b)).json() == []
    r = api.patch("/texts/1", json={"content": "чужой"}, headers=sign(user_b, [1, "чужой"]))
    assert r.status_code == 404
    assert api.delete("/texts/1", headers=sign(user_b, [1])).status_code == 404


# ---------- шифрование ----------
def test_encrypt(api):
    user = new_user(api)
    r = crypt(api, user, "/encrypt", 3, "ТАБЛИЦА")
    assert r.status_code == 200
    assert r.json()["result"] == "ТЛААИБЦ"


def test_decrypt(api):
    user = new_user(api)
    assert crypt(api, user, "/decrypt", 3, "ТЛААИБЦ").json()["result"] == "ТАБЛИЦА"


def test_encrypt_by_text_id(api):
    user = new_user(api)
    add(api, user, "ПРИВЕТ МИР")
    assert crypt(api, user, "/encrypt", 4, text_id=1).json()["result"] == "ПЕИРТРИ ВМ"


@pytest.mark.parametrize("text, columns", [("А", 2), ("ПЕРЕСТАНОВКА", 4), ("ПЕРЕСТАНОВКА", 5),
                                           ("Шифр, 2026!", 7), ("КОРОТКО", 10)],
                         ids=["one-letter", "full-table", "partial-table", "symbols", "cols>len"])
def test_encrypt_decrypt_back(api, text, columns):
    user = new_user(api)
    secret = crypt(api, user, "/encrypt", columns, text).json()["result"]
    assert crypt(api, user, "/decrypt", columns, secret).json()["result"] == text


def test_encrypt_without_source(api):
    user = new_user(api)
    r = crypt(api, user, "/encrypt", 3)
    assert r.status_code == 400
    assert r.json()["detail"] == "Нужен content или text_id"


def test_encrypt_one_column(api):
    user = new_user(api)
    assert crypt(api, user, "/encrypt", 1, "ТАБЛИЦА").status_code == 422


# ---------- история ----------
def test_history(api):
    user = new_user(api)
    add(api, user)
    crypt(api, user, "/encrypt", 3, text_id=1)
    r = api.get("/history", headers=sign(user))
    assert [h["action"] for h in r.json()] == ["регистрация", "добавление текста", "шифрование"]
    assert r.json()[2]["details"]["output"] == "ТЛААИБЦ"


def test_clear_history(api):
    user_a = new_user(api)
    user_b = new_user(api, "user_b")
    add(api, user_a)
    r = api.delete("/history", headers=sign(user_a))
    assert r.json() == {"deleted": 2}
    assert api.get("/history", headers=sign(user_a)).json() == []
    assert len(api.get("/history", headers=sign(user_b)).json()) == 1


# ---------- подпись запросов ----------
def test_no_headers(api):
    assert api.get("/history").status_code == 422


def test_wrong_sign(api):
    user = new_user(api)
    h = sign(user)
    h["X-Sign"] = "f" * 32
    r = api.get("/history", headers=h)
    assert r.status_code == 401
    assert r.json()["detail"] == "Подпись не совпала"


def test_changed_parameter(api):
    user = new_user(api)
    r = api.post("/texts", json={"content": "ПОДМЕНА"}, headers=sign(user, ["ТАБЛИЦА"]))
    assert r.status_code == 401


def test_repeat_request(api):
    user = new_user(api)
    h = sign(user)
    assert api.get("/history", headers=h).status_code == 200
    r = api.get("/history", headers=h)
    assert r.status_code == 401
    assert r.json()["detail"] == "Повторный запрос"


@pytest.mark.parametrize("shift, code", [(-120, 200), (-240, 401), (240, 401)])
def test_time_window(api, shift, code):
    user = new_user(api)
    assert api.get("/history", headers=sign(user, shift=shift)).status_code == code


@pytest.mark.parametrize("x_time", ["abc", "nan"])
def test_time_not_number(api, x_time):
    user = new_user(api)
    h = {"X-User": "1", "X-Time": x_time, "X-Sign": app_module.RequestSign.make([], x_time, user["api_key"])}
    r = api.get("/history", headers=h)
    assert r.status_code == 401
    assert r.json()["detail"] == "Время запроса не число"
