import hashlib
import sys
import time

import requests

# чтобы русский текст правильно читался и при запуске через перенаправление ввода
if hasattr(sys.stdin, "reconfigure"):
    sys.stdin.reconfigure(encoding="utf-8", errors="replace")
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

adres = "http://127.0.0.1:8000"


class klient:
    """Консольный клиент: хранит api_key и подписывает каждый запрос"""

    def __init__(self, adres):
        self.adres = adres
        self.kluch = None
        self.imya = None
        self.polz_id = None
        self.posl_vremya = 0.0

    def podpis(self, param):
        # сервер требует, чтобы время каждого запроса было больше предыдущего
        vremya = max(time.time(), self.posl_vremya + 0.001)
        self.posl_vremya = vremya
        x_time = str(round(vremya, 3))
        stroka = ":".join([x_time] + ["" if p is None else str(p) for p in param] + [self.kluch])
        return {"X-User": str(self.polz_id), "X-Time": x_time,
                "X-Sign": hashlib.md5(stroka.encode()).hexdigest()}

    def otprav(self, metod, put, param=(), telo=None, s_podp=True):
        zag = self.podpis(param) if s_podp else {}
        otv = requests.request(metod, self.adres + put, json=telo, headers=zag)
        dann = otv.json()
        if otv.status_code >= 400:
            osh = dann.get("detail") if isinstance(dann, dict) else dann
            raise RuntimeError(f"{otv.status_code}: {osh}")
        return dann

    def voiti(self, put, login, parol):
        dann = self.otprav("POST", put, telo={"login": login, "password": parol}, s_podp=False)
        self.kluch = dann["api_key"]
        self.polz_id = dann["user_id"]
        self.imya = login
        return dann

    def smena_parolya(self, star, nov):
        dann = self.otprav("PATCH", "/users/password", [star, nov],
                           {"old_password": star, "new_password": nov})
        self.kluch = dann["api_key"]
        return dann

    def dobav(self, tekst):
        return self.otprav("POST", "/texts", [tekst], {"content": tekst})

    def vse(self):
        return self.otprav("GET", "/texts")

    def odin(self, tekst_id):
        return self.otprav("GET", f"/texts/{tekst_id}", [tekst_id])

    def izmen(self, tekst_id, tekst):
        return self.otprav("PATCH", f"/texts/{tekst_id}", [tekst_id, tekst], {"content": tekst})

    def udal(self, tekst_id):
        return self.otprav("DELETE", f"/texts/{tekst_id}", [tekst_id])

    def shifr(self, put, columns, content=None, text_id=None):
        return self.otprav("POST", put, [columns, content, text_id],
                           {"columns": columns, "content": content, "text_id": text_id})

    def istor(self):
        return self.otprav("GET", "/history")

    def ochist_istor(self):
        return self.otprav("DELETE", "/history")


def vvod_id():
    vvod = input("id текста: ").strip()
    if not vvod.isdigit():
        raise RuntimeError("id должен быть числом")
    return int(vvod)


def vvod_stolbcov():
    vvod = input("Число столбцов (ключ, от 2): ").strip()
    if not vvod.isdigit() or int(vvod) < 2:
        raise RuntimeError("ключ – целое число от 2")
    return int(vvod)


def vvod_shifr(kl, put):
    columns = vvod_stolbcov()
    vvod = input("Текст или id сохранённого текста (#id): ").strip()
    if vvod.startswith("#") and vvod[1:].isdigit():
        dann = kl.shifr(put, columns, text_id=int(vvod[1:]))
    else:
        dann = kl.shifr(put, columns, content=vvod)
    print(f"Столбцов: {dann['columns']}")
    print("Результат:", dann["result"])


def nach_menu(kl):
    while kl.kluch is None:
        print("\n1 – регистрация, 2 – вход, 0 – выход")
        vybor = input("> ").strip()
        if vybor == "0":
            return False
        if vybor not in ("1", "2"):
            continue
        login = input("Логин: ")
        parol = input("Пароль: ")
        try:
            dann = kl.voiti("/users" if vybor == "1" else "/users/login", login, parol)
            print(f"Вы вошли как {login}, ключ {dann['api_key']}")
        except RuntimeError as osh:
            print("Ошибка", osh)
        except requests.ConnectionError:
            print("Сервер недоступен")
    return True


def osn_menu(kl):
    while True:
        print(f"\n[{kl.imya}] 1 – добавить текст, 2 – все тексты, 3 – один текст, 4 – изменить текст,\n"
              "5 – удалить текст, 6 – зашифровать, 7 – расшифровать, 8 – история, 9 – удалить историю,\n"
              "10 – сменить пароль, 0 – выход")
        vybor = input("> ").strip()
        try:
            if vybor == "1":
                t = kl.dobav(input("Текст: "))
                print(f"Текст сохранён, id = {t['id']}")
            elif vybor == "2":
                for t in kl.vse():
                    print(f"{t['id']}: {t['content']}")
            elif vybor == "3":
                t = kl.odin(vvod_id())
                print(f"{t['id']}: {t['content']}")
            elif vybor == "4":
                tekst_id = vvod_id()
                t = kl.izmen(tekst_id, input("Новый текст: "))
                print(f"Текст {t['id']} изменён")
            elif vybor == "5":
                print(kl.udal(vvod_id())["message"])
            elif vybor == "6":
                vvod_shifr(kl, "/encrypt")
            elif vybor == "7":
                vvod_shifr(kl, "/decrypt")
            elif vybor == "8":
                for h in kl.istor():
                    print(f"{h['at']}  {h['action']}")
            elif vybor == "9":
                print(f"Удалено записей: {kl.ochist_istor()['deleted']}")
            elif vybor == "10":
                dann = kl.smena_parolya(input("Старый пароль: "), input("Новый пароль: "))
                print(f"Пароль изменён, новый ключ {dann['api_key']}")
            elif vybor == "0":
                return
        except RuntimeError as osh:
            print("Ошибка", osh)
        except requests.ConnectionError:
            print("Сервер недоступен")


if __name__ == "__main__":
    kl = klient(adres)
    if nach_menu(kl):
        osn_menu(kl)
