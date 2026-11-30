# Sentinel

Linux uç nokta olayları için canlı izleme ve inceleme paneli.

## Yerel çalıştırma

- Backend için diğer proje klasöründe `python backend/main.py` çalıştır. Backend varsayılan olarak `127.0.0.1:8000` adresini dinler.
- Panel klasöründe `npm ci` ve ardından `npm start` çalıştır. Paneli `http://localhost:3000` adresinden aç.
- Ajan ve backend ortamında aynı rastgele `SENTINEL_INGEST_TOKEN` değerini kullan. Ajan Linux ve BCC gerektirir. systemd kullanıyorsan değeri yalnızca yetkili kullanıcıların okuyabildiği `/etc/sentinel/agent.env` dosyasında tanımla ve servisteki Python ile ajan yollarını kurulumuna göre düzenle.
- Farklı bir adres kullanıyorsan panelde `REACT_APP_SENTINEL_API`, backend'de `SENTINEL_DASHBOARD_ORIGIN` tanımla. Uzak erişimde geçmiş ve WebSocket akışını kimlik doğrulamalı HTTPS proxy arkasında yayınla.
- Gerekirse backend'de `SENTINEL_LLM_URL` ile yerel model adresini değiştir. Model erişilemediğinde olay kaydı tutulur.

Panel son 100 olayı gösterir. Yüksek riskli olaylar inceleme için işaretlenir. Eski `BLOCKED` kayıtları doğrulanmış bir sonlandırma sayılmaz.

`npm test -- --watchAll=false --runInBand` panel testini, `npm run build` üretim derlemesini çalıştırır.

## Olay incelemesi

Backend ortamında ajan anahtarından ayrı bir `SENTINEL_REVIEW_TOKEN` tanımla. Panelde yüksek riskli bir olayı açıp inceleme anahtarını girerek olayı incelendi olarak işaretleyebilirsin. İşlem SQLite'a kaydedilir ve açık panellere iletilir. Anahtar panel tarafından tarayıcı depolamasına yazılmaz. Paneldeki inceleme sayacı ve filtresi son 100 kayıtla sınırlıdır.
