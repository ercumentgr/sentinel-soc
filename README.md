# Sentinel

Linux uç nokta olaylarını toplayan ve inceleme için canlı olarak gösteren prototip.

- `agent/` BCC/eBPF olay toplayıcısı. Linux ve sistem BCC Python paketi gerekir.
- `backend/` FastAPI, SQLite ve isteğe bağlı yerel dil modeli.
- `dashboard/` React izleme ve inceleme paneli.

Backend ortamını `python -m pip install -r requirements.txt` ile hazırla. Başlatma ve erişim anahtarı ayarları için [panel kılavuzuna](dashboard/README.md) bak. Bu kılavuzdaki backend ve ajan yolları depo köküne göredir.
