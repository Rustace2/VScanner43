# VScanner

Polski interfejs do przesyłania plików i prezentowania raportów z VirusTotal API v3. Projekt jest przygotowany jako Cloudflare Pages + Pages Functions.

## Ważne ograniczenia i prywatność

- To nie jest własny silnik antywirusowy. Raport pochodzi z VirusTotal i zależy od dostępnych silników oraz limitów API.
- Nie istnieje skaner, który wykrywa 100% malware. Wynik 0/X nie gwarantuje bezpieczeństwa.
- Zgodnie z dokumentacją VirusTotal próbki/IoC przesłane przez standardowe API mogą zostać dodane do wspólnego zbioru danych i udostępnione społeczności. **Nie wysyłaj plików prywatnych, poufnych, dokumentów osobistych ani plików zawierających dane innych osób.**
- Publiczne API ma niskie limity zapytań (dokumentacja podaje domyślnie maksymalnie 4 zapytania w ciągu minuty). Nie udostępniaj swojego klucza API innym osobom ani nie uruchamiaj masowego skanowania.
- Upload w tym starterze jest ograniczony do 32 MB, zgodnie z podstawowym endpointem VirusTotal.
- Dowolne rozszerzenie może zostać przesłane, ale nie każdy silnik analizuje każdy format.

## Konfiguracja

1. Utwórz konto VirusTotal Community i wygeneruj API key.
2. Utwórz projekt Cloudflare Pages, przesyłając zawartość tego folderu przez połączenie z repozytorium Git.
3. W Cloudflare otwórz projekt → **Settings → Variables and Secrets**.
4. Dodaj zaszyfrowany sekret o nazwie `VT_API_KEY` i wklej swój klucz. Nigdy nie umieszczaj klucza w `app.js`, `index.html` ani w publicznym repozytorium.
5. Wdróż projekt ponownie. Strona i funkcje API będą dostępne pod adresem `twoj-projekt.pages.dev`.

## Ustawienia Pages

- Framework preset: None
- Build command: (puste)
- Build output directory: `/` (root projektu)

Folder `functions/` musi pozostać w katalogu głównym projektu, obok `index.html`.

## Test lokalny

Wymaga Node.js:
```bash
npx wrangler pages dev .
```
Dodaj lokalny plik `.dev.vars` z zawartością:
```text
VT_API_KEY="WKLEJ_TUTAJ_SWÓJ_KLUCZ"
```
Nie dodawaj `.dev.vars` do repozytorium.

## API

- `POST /api/scan` — przyjmuje `multipart/form-data` z polem `file`.
- `GET /api/report?id=...` — sprawdza status analizy i po jej zakończeniu zwraca raport pliku.

## Licencja

Kod interfejsu VScanner jest udostępniony jako starter do własnego projektu. VirusTotal i jego API są usługą zewnętrzną i podlegają własnym warunkom.
