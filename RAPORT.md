# Raport - Security by Design

Aplikacja `Python/Flask_Book_Library`

---

## Zadanie 1 - wyciek danych wrażliwych w logach

### Przebieg

```shell
cd Python/Flask_Book_Library
docker build -t task1-python .
docker run -p 5050:5000 task1-python
```

Wykonano wszystkie funkcje aplikacji: klienci (dodanie, dodanie klienta o istniejącej nazwie, edycja, usunięcie), książki (dodanie, podgląd, edycja, usunięcie), wypożyczenia (dodanie, podgląd, zwrot). Następnie przejrzano wyjście `docker logs`.

### Znalezione wycieki

**1. Pełne dane klienta przy każdym dodaniu.** Konstruktor `Customer.__init__` wypisuje `str(self)`, a `__repr__` zawiera PESEL, ulicę i numer mieszkania:

```
Getting: Customer(ID: None, Name: JanKowalski, City: Warszawa, Age: 30, Pesel: 90010112345, Street: Marszalkowska, AppNo: 12)
```

**2. Parametry zapytania SQL w komunikacie błędu.** Przy nieudanym zapisie (np. klient o nazwie, która już istnieje – ograniczenie `UNIQUE`) SQLAlchemy dołącza do treści wyjątku wartości wszystkich parametrów. Widok `create_customer` wypisuje ten komunikat do logów **i zwraca go klientowi w odpowiedzi HTTP 500**:

```
Error creating customer: (sqlite3.IntegrityError) UNIQUE constraint failed: customers.name
[SQL: INSERT INTO customers (name, city, age, pesel, street, "appNo") VALUES (?, ?, ?, ?, ?, ?)]
[parameters: ('JanKowalski', 'Krakow', '41', '81020254321', 'Florianska', '7')]
```

### Poprawka

Format logów pozostaje bez zmian – zmieniają się tylko wartości wrażliwe, które są zastępowane gwiazdkami o tej samej długości.

`project/customers/models.py`:

```diff
+def mask(value):
+    """Replace every character of a sensitive value with '*' (keeps its length)."""
+    if value is None:
+        return None
+    return '*' * len(str(value))
+
 ...
     def __repr__(self):
-        return f"Customer(ID: {self.id}, Name: {self.name}, City: {self.city}, Age: {self.age}, Pesel: {self.pesel}, Street: {self.street}, AppNo: {self.appNo})"
+        # PESEL and address (street, apartment number) are personal data -
+        # mask them so they never end up in logs, tracebacks or debug output.
+        return f"Customer(ID: {self.id}, Name: {self.name}, City: {self.city}, Age: {self.age}, Pesel: {mask(self.pesel)}, Street: {mask(self.street)}, AppNo: {mask(self.appNo)})"
```

Maskowanie jest w `__repr__`, a nie tylko w jednym `print`, bo `repr` obiektu trafia wszędzie tam, gdzie obiekt zostanie zalogowany (tracebacki, debugger, przyszłe logi) – dane są chronione u źródła.

`project/__init__.py`:

```diff
 app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
+# Do not put bound SQL parameters (e.g. PESEL, address) into exception messages,
+# which are printed to the logs and returned in error responses.
+app.config['SQLALCHEMY_ENGINE_OPTIONS'] = {'hide_parameters': True}
```

`hide_parameters` to wbudowana opcja silnika SQLAlchemy – usuwa wartości parametrów z komunikatów wyjątków, zostawiając treść zapytania.

### Weryfikacja

Po przebudowaniu obrazu i powtórzeniu tego samego scenariusza:

```
Getting: Customer(ID: None, Name: JanKowalski, City: Warszawa, Age: 30, Pesel: ***********, Street: *************, AppNo: **)
Customer added successfully
Getting: Customer(ID: None, Name: JanKowalski, City: Krakow, Age: 41, Pesel: ***********, Street: **********, AppNo: *)
Error creating customer: (sqlite3.IntegrityError) UNIQUE constraint failed: customers.name
[SQL: INSERT INTO customers (name, city, age, pesel, street, "appNo") VALUES (?, ?, ?, ?, ?, ?)]
[SQL parameters hidden due to hide_parameters=True]
```

Przeszukanie logów (`docker logs … | grep`) pod kątem wszystkich użytych numerów PESEL i nazw ulic nie zwraca żadnego wyniku. Odpowiedź HTTP 500 również nie zawiera już parametrów.

Uwagi: imię/nazwisko i miasto pozostawiono jawne, zgodnie z treścią zadania (PESEL, adres). Gdyby polityka wymagała maskowania także imienia i nazwiska, wystarczy ta sama funkcja `mask()` w `__repr__`. Nazwa klienta pojawia się też w logu dostępowym, w adresie `/loans/customers/details/<nazwa>`.

---

## Zadanie 2 – wyciek sekretów (gitleaks)

```shell
docker run -v "$(pwd)":/path zricethezav/gitleaks:latest detect --source="/path" -v
```

Wynik: `leaks found: 3`.

### Weryfikacja zgłoszeń

| # | Plik | Commit | Reguła | Ocena | Uzasadnienie |
|---|------|--------|--------|-------|--------------|
| 1 | `deployment.key` | `bc17b7d` | `private-key` | **Prawdziwie pozytywny** | Poprawny klucz prywatny RSA 512-bit – `openssl rsa -check` wczytuje go bez błędu. Plik usunięto w commicie `fd67400` („remove artifacts”), ale nadal jest w historii: `git show bc17b7d:deployment.key`. |
| 2 | `deployment2.key` | `de9d7b8` | `private-key` | **Prawdziwie pozytywny** (duplikat #1) | Identyczna treść jak #1. W `bc17b7d` zmieniono tylko nagłówek na `BEGIN PRIVATE KEY`, więc gitleaks nie zgłosił go drugi raz. |
| 3 | `awscredentials.json` | `bc17b7d` | `private-key` | **Wzorzec poprawny, sekret fikcyjny** – w praktyce fałszywy alarm | Mimo nazwy to plik konta serwisowego GCP (`"type": "service_account"`, `…iam.gserviceaccount.com`) projektu `test-project`. Pole `private_key` nie jest poprawnym kluczem: base64 jest przeplatane ciągami `ASDASD`, a openssl zwraca `bad base64 decode`. Nie daje więc dostępu, ale tego typu plik nie powinien trafiać do repozytorium. |

Żadne zgłoszenie nie jest klasycznym fałszywym alarmem typu „słowo `password` jako nazwa zmiennej” – wszystkie trzy to wartości zapisane na sztywno.

### Czego gitleaks nie wykrył (fałszywie negatywne)

Ręczny przegląd kodu wskazał sekrety, których gitleaks nie zgłosił. Reguła ogólna wymaga minimalnej entropii, a te wartości są krótkie i proste:

| Lokalizacja | Wartość | Komentarz |
|-------------|---------|-----------|
| `Python/Flask_Book_Library/Dockerfile:10` | `ENV PASSWORD=1qaz@WSX` | Hasło na sztywno, dodatkowo zapisane w obrazie (widoczne przez `docker inspect`). Słabe – sekwencja klawiszy. |
| `Python/Flask_Book_Library/project/__init__.py:10` | `SECRET_KEY = 'supersecret'` | Klucz podpisujący ciasteczka sesji i tokeny CSRF – znając go, można je podrobić. |

### Rekomendacje

- Klucz z #1/#2 uznać za skompromitowany i unieważnić. Usunięcie pliku nowym commitem nie usuwa go z historii ani z forków.
- Wyczyścić historię, np. `git filter-repo --invert-paths --path deployment.key --path deployment2.key --path awscredentials.json`, a następnie wykonać force push.
- Sekrety przekazywać przez zmienne środowiskowe lub menedżer sekretów (np. `app.config['SECRET_KEY'] = os.environ['SECRET_KEY']`), a gitleaks uruchamiać jako hook pre-commit i w CI.

---

## Zadanie 3 – podatności bibliotek OpenSource

```shell
cd Python/Flask_Book_Library
docker run -v "$(pwd)":/sources pyupio/safety safety check -r /sources/requirements-task.txt --full-report
```

Sprawdzono 18 pakietów i wykryto 17 podatności w 5 pakietach:

| Pakiet | Wersja | Liczba | Rodzaj (ID Safety) |
|--------|--------|--------|--------------------|
| werkzeug | 2.3.7 | 8 | RCE przez debugger (71594); DoS przy parsowaniu multipart (62019, 71595, 73889); `safe_join` na Windows (73969, 82196, 84324, 86908) |
| jinja2 | 3.1.2 | 5 | XSS przez filtr `xmlattr` (64227, 71591); ucieczka z sandboksa (74735, 75976, 76378) |
| mako | 1.2.4 | 2 | Path traversal w `TemplateLookup.get_template()` (93670, 98067) |
| flask | 2.3.3 | 1 | Brak nagłówka `Vary: Cookie` (86909) |
| healpy | 1.8.0 | 1 | Dołączony podatny `libcurl` (61774) |

Darmowa baza Safety nie podaje ocen CVSS, więc krytyczność ustalono na podstawie NVD.

### Analiza: healpy 1.8.0 – Safety 61774 → CVE-2023-38545

**Krytyczność:** CVSS 3.1 **9.8 CRITICAL** wg NVD (`AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`); projekt curl ocenia ją jako HIGH. To najwyższa ocena wśród zgłoszeń – dla porównania debugger Werkzeug (CVE-2024-34069) ma 7.5.

**Przyczyna podatności:** przepełnienie bufora na stercie w obsłudze handshake'u SOCKS5 w libcurl 7.69.0–8.3.0. Do wywołania potrzebne są jednocześnie:

- połączenie przez proxy SOCKS5 z rozwiązywaniem nazw po stronie proxy (`socks5h://` lub `CURLPROXY_SOCKS5_HOSTNAME`),
- nazwa hosta dłuższa niż 255 bajtów,
- „wolny” handshake – libcurl przełącza się wtedy na lokalne rozwiązywanie nazwy, ale kopiuje całą, zbyt długą nazwę do zbyt małego bufora.

W praktyce atak polega na tym, że złośliwy serwer przekierowuje klienta (HTTP 30x) na adres z bardzo długą nazwą hosta, a klient łączy się przez proxy `socks5h`.

**Związek z healpy:** healpy (biblioteka astronomiczna HEALPix) korzysta z cfitsio, które używa libcurl do otwierania plików FITS z adresów URL. Paczki healpy do wersji 1.16.6 dołączały podatną wersję libcurl.

**Możliwość wykorzystania w badanej aplikacji:**

1. `healpy` nie jest nigdzie importowany – `grep -rn healpy --include='*.py' .` nic nie zwraca.
2. Pakiet występuje tylko w `requirements-task.txt`. `Dockerfile` instaluje `requirements.txt`, więc w działającym kontenerze healpy **nie jest w ogóle zainstalowany**.
3. Nawet po instalacji podatna ścieżka wymaga pobierania plików przez libcurl i proxy SOCKS5. Aplikacja (prosty CRUD biblioteki) nie wykonuje takich operacji i nie korzysta z proxy.
4. Wersja 1.8.0 to wyłącznie paczka źródłowa z 22.06.2014 r. Jest starsza niż libcurl 7.69.0 (marzec 2020 r.), więc nie mogła dołączać podatnej wersji libcurl. Zakres Safety `<=1.16.6` jest szeroki, a ryzyko zależałoby wyłącznie od systemowego libcurl, a nie od healpy.

**Wniosek:** w pakiecie healpy wykryto podatność krytyczną (heap overflow w dołączonym libcurl, możliwe RCE). Jej wykorzystanie wymaga pobierania plików przez libcurl i proxy SOCKS5 z rozwiązywaniem nazw po stronie proxy. Badana aplikacja nie importuje healpy, nie instaluje go w obrazie i nie wykonuje takich operacji, więc prawdopodobieństwo wykorzystania jest minimalne. Rekomendacja: usunąć nieużywaną zależność z `requirements-task.txt` (albo, jeśli jest potrzebna, zaktualizować do najnowszej wersji).

### Podatność najistotniejsza dla aplikacji - Werkzeug CVE-2024-34069 (7.5 HIGH)

RCE przez debugger Werkzeug. Atakujący musi nakłonić programistę do wejścia na kontrolowaną domenę, znać PIN debuggera i trafić w URL, który go wywołuje.

- W kontenerze debugger jest **wyłączony**: `flask run` jest uruchamiany bez `--debug` i `FLASK_DEBUG`, a `FLASK_ENV=development` z `Dockerfile` od Flask 2.3 nie działa. Potwierdza to log: `Debug mode: off`.
- `app.py` wywołuje jednak `app.run(debug=True)`, więc przy uruchomieniu `python app.py` na stacji programisty debugger jest aktywny.

Rekomendacja: Werkzeug ≥ 3.0.3 (a najlepiej aktualizacja Flask, Werkzeug, Jinja2 i Mako do bieżących wersji) oraz usunięcie `debug=True`.

### CVEs

- [NVD – CVE-2023-38545](https://nvd.nist.gov/vuln/detail/CVE-2023-38545)
- [curl – SOCKS5 heap buffer overflow (CVE-2023-38545)](https://curl.se/docs/CVE-2023-38545.html)
- [Safety – cURL Vulnerability CVE-2023-38545 for Python Systems](https://www.getsafety.com/blog-posts/curl-vulnerability-cve-2023-38545-for-python-systems)
- [NVD – CVE-2024-34069](https://nvd.nist.gov/vuln/detail/CVE-2024-34069)
