# Recamán Şifreleme Sitesi

## Dosyalar
- `server.c`: Şifreleme/şifre çözme algoritması ve HTTP sunucusu (C).
- `index.html`, `style.css`: Türkçe web arayüzü.
- `app.js`: Arayüzü C sunucusuna bağlar; şifreleme algoritması içermez.
- `Dockerfile`: Render üzerinde dağıtım için.

## Yerel çalıştırma (macOS / Linux)
```bash
clang server.c -o recaman_server
./recaman_server
```
Tarayıcıdan `http://127.0.0.1:8080` adresini aç.

## Render
GitHub deposuna bu klasördeki dosyaları yükle. Render'da **New → Web Service** seç, depoyu bağla ve Runtime olarak **Docker** seç. Root Directory boş, Dockerfile Path `./Dockerfile` kalsın.

## Not
Şifreli metinde tire kullanılmaz. Sayılar, seçilen anahtara göre sabit genişlikte bitişik yazılır; çözme işlemi aynı anahtarla yapılmalıdır. Harfler (A-Z) ve rakamlar (0-9) şifrelenir; rakamlar 61-70 aralığındaki kodlarla (+anahtar) temsil edilir, böylece çözme sırasında şifre kodlarıyla karışmaz. Diğer karakterler (boşluk, noktalama işaretleri, Türkçe harfler) olduğu gibi korunur.
