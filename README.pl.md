# Kryptografia postkwantowa w sieci domowej

[English](README.md) · [Wyniki i wykresy](docs/findings.md) · [Opis kolumn](data/README.md) · [Metody](docs/methods.md) · [Benchmarki w C](benchmarks/README.md)

W teście Nginx przejście z X25519 na X25519MLKEM768 wydłużyło uzgadnianie TLS o **0,406 ms** i zwiększyło ilość danych TCP o **2 254 B**. W odrębnym doświadczeniu z certyfikatami ML-DSA-65 wysłanie certyfikatu pośredniego wydłużyło uzgadnianie o **98,12 ms**, gdy do czasu obiegu dodano 100 ms, a początkowe okno TCP miało dziesięć segmentów. Przy dwudziestu segmentach mediana różnic wyniosła **0,08 ms**.

![Mediana dodatkowego czasu TLS rośnie wraz z dodanym opóźnieniem dla IW10 i pozostaje bliska zeru dla IW20.](figures/sweep.svg)

Klient znał certyfikat pośredni w obu wariantach. Dzięki temu badanie mierzyło koszt wysłania dodatkowych danych. W zwykłej usłudze pominięcie certyfikatu pośredniego może uniemożliwić weryfikację łańcucha.

## Jak sprawdzić wyniki

W katalogu głównym uruchom polecenia z Pythonem 3.12. Analiza podstawowa działa offline bez instalowania pakietów i bez uprawnień administratora.

```sh
python3 -B reproduce.py
python3 -B -m unittest discover -s tests -v
```

Program przelicza 19 tabel, odtwarza siedem wykresów i porównuje je z opublikowanymi plikami.

Przed publikacją uruchom `python3 -B reproduce.py --release` w czystej kopii projektu. Ta opcja sprawdza dodatkowo [sumy SHA-256](SHA256SUMS), listę plików, odnośniki, typowe wzorce identyfikatorów oraz indeks Git, jeśli jest dostępny. Pobrane pliki, eksporty i środowiska wirtualne trzymaj poza repozytorium. Przejrzyj zmiany przed aktualizacją sum i dodaniem plików do indeksu. Zgodność sum nie potwierdza autorstwa ani nie gwarantuje prywatności.

Aby przeliczyć również sześć tabel z przedziałami ufności i wynikami testów statystycznych, użyj osobnego środowiska. Pobieranie zależności może wymagać internetu.

```sh
python3 -m venv ../pqc-env
../pqc-env/bin/python -m pip install -r requirements-stats.txt
../pqc-env/bin/python -B reproduce.py --stats
```

## Jak czytać dane

| Eksperyment | Liczba połączeń | Wyniki |
|---|---:|---|
| SSH, dwa urządzenia i po dwie serie | 1 000 | [Różnice w parach](results/ssh-paired.csv) |
| Nginx, stały certyfikat ECDSA | 200 | [Czasy i liczba bajtów](results/nginx.csv) |
| TLS, cztery kombinacje algorytmów | 400 | [Efekty czynników](results/factorial-effects.csv) |
| TLS, zmiana i przywrócenie okna TCP | 1 500 | [Pomiary przed ACK i po nim](results/chain.csv) |
| TLS, sześć opóźnień i dwa rozmiary okna | 6 000 | [Porównania](results/sweep-effects.csv) · [Przedziały ufności](results/ci-sweep.csv) |
| **Łącznie** | **9 100** | |

Dla każdej pary najpierw obliczamy różnicę w obrębie rundy. Potem wyznaczamy medianę różnic. W pliku [ci-sweep.csv](results/ci-sweep.csv) wybierz `metric=intermediate` i `added_ms=100`, żeby sprawdzić wynik z początku artykułu. Kolumny `ci_low` i `ci_high` wyznaczają granice 95-procentowego przedziału ufności. Kolumny `p05` i `p95` w pliku z porównaniami opisują rozrzut pojedynczych różnic.

Poza główną próbą są [test TCP_NODELAY](results/nodelay.csv), [podpisy](results/signatures.csv), [operacje wymiany kluczy](results/kem.csv), [DNS](results/dns-tcp.csv), [VPN](results/vpn.csv) oraz [scenariusze zatrzymania rotacji kluczy](results/failure.csv).

Dane pozwalają sprawdzić obliczenia. Nie da się na ich podstawie powtórzyć analizy surowych pakietów ani weryfikacji podpisów DNSSEC. Pominięto pełne logi, surowe pakiety, nazwy hostów, klucze i konfiguracje sieci. Dokumentacja techniczna i podpisy wykresów są po angielsku. Do tej wersji nie dołączono otwartej licencji.
