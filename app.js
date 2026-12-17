const $ = (id) => document.getElementById(id);
const statusBox = $("status");

function setStatus(message, isError = false) {
  statusBox.textContent = message;
  statusBox.classList.toggle("error", isError);
}

async function request(endpoint, text) {
  const key = Number($("key").value);
  if (!Number.isInteger(key) || key < 0 || key > 900) {
    throw new Error("Anahtar 0 ile 900 arasında bir tam sayı olmalı.");
  }
  const response = await fetch(endpoint, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ text, key })
  });
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || "İşlem başarısız oldu.");
  return data.result;
}

async function run(button, task) {
  button.disabled = true;
  setStatus("İşleniyor...");
  try {
    await task();
    setStatus("İşlem tamamlandı.");
  } catch (error) {
    setStatus(error.message || "Bir hata oluştu.", true);
  } finally {
    button.disabled = false;
  }
}

$("encrypt").addEventListener("click", () => run($("encrypt"), async () => {
  const text = $("plain").value;
  if (!text) throw new Error("Lütfen şifrelenecek bir metin yaz.");
  $("cipher").value = await request("/api/encrypt", text);
}));

$("decrypt").addEventListener("click", () => run($("decrypt"), async () => {
  const text = $("cipher").value;
  if (!text) throw new Error("Lütfen çözülecek şifreli metni yaz.");
  $("plain").value = await request("/api/decrypt", text);
}));

$("clear").addEventListener("click", () => {
  $("plain").value = "";
  $("cipher").value = "";
  setStatus("Alanlar temizlendi.");
});

$("copy").addEventListener("click", async () => {
  if (!$("cipher").value) return setStatus("Kopyalanacak şifreli metin yok.", true);
  try {
    await navigator.clipboard.writeText($("cipher").value);
    setStatus("Şifreli metin kopyalandı.");
  } catch {
    setStatus("Tarayıcı kopyalamaya izin vermedi.", true);
  }
});
