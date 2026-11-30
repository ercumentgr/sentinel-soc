import React, { useEffect, useState } from 'react';
import { Activity, ArrowUpRight, Fingerprint, Radio, Search, Shield, Terminal } from 'lucide-react';
import './App.css';

const api = new URL(process.env.REACT_APP_SENTINEL_API || 'http://localhost:8000');
const socketUrl = new URL('/ws', api);
socketUrl.protocol = api.protocol === 'https:' ? 'wss:' : 'ws:';

const statusLabels = {
  REVIEW_REQUIRED: 'İnceleme gerekli',
  MONITORED: 'İzlendi',
  BLOCKED: 'Eski kayıt · belirsiz',
  KILLED: 'Sonlandırıldı',
};

function timestamp(value) {
  if (!value?.includes('T')) return value || '—';
  return new Date(value).toLocaleString('tr-TR', { dateStyle: 'short', timeStyle: 'medium' });
}

function App() {
  const [events, setEvents] = useState([]);
  const [connection, setConnection] = useState('Bağlanıyor');
  const [query, setQuery] = useState('');
  const [onlyHighRisk, setOnlyHighRisk] = useState(false);
  const [selectedId, setSelectedId] = useState(null);
  const [onlyPending, setOnlyPending] = useState(false);
  const [reviewToken, setReviewToken] = useState('');
  const [reviewing, setReviewing] = useState(false);
  const [reviewError, setReviewError] = useState(null);

  useEffect(() => {
    const controller = new AbortController();
    let socket;
    let retry;
    let disposed = false;

    function connect() {
      const live = new Map();
      const current = new WebSocket(socketUrl);
      socket = current;
      const apply = () => setEvents(previous => {
        const merged = new Map(previous.map(event => [event.id, event]));
        for (const [id, patch] of live) {
          const event = merged.get(id);
          if (event || patch.comm) merged.set(id, { ...event, ...patch });
        }
        return [...merged.values()].sort((a, b) => b.id - a.id).slice(0, 100);
      });

      current.onopen = async () => {
        setConnection('Canlı');
        try {
          const response = await fetch(new URL('/events', api), { signal: controller.signal });
          if (!response.ok) throw new Error('Geçmiş alınamadı');
          const history = await response.json();
          if (disposed || socket !== current || current.readyState !== WebSocket.OPEN) return;
          setEvents(history);
          apply();
        } catch {
          if (!disposed && socket === current && current.readyState === WebSocket.OPEN) setConnection('Geçmiş alınamadı');
        }
      };

      current.onmessage = ({ data }) => {
        try {
          const message = JSON.parse(data);
          if (message.type === 'event') live.set(message.event.id, { ...message.event, ...live.get(message.event.id) });
          if (message.type === 'analysis') {
            live.set(message.id, { ...live.get(message.id), ai: message.ai });
          }
          if (message.type === 'review') {
            live.set(message.id, { ...live.get(message.id), reviewed_at: message.reviewed_at });
          }
          while (live.size > 200) live.delete(live.keys().next().value);
          apply();
        } catch {
          setConnection('Akış verisi okunamadı');
        }
      };

      current.onclose = () => {
        if (disposed) return;
        setConnection('Yeniden bağlanıyor');
        retry = setTimeout(connect, 2500);
      };
    }

    connect();
    return () => {
      disposed = true;
      controller.abort();
      clearTimeout(retry);
      socket.onclose = null;
      socket.onmessage = null;
      socket.close();
    };
  }, []);

  const highRisk = events.filter(event => event.score >= 90).length;
  const pending = events.filter(event => event.action_type === 'REVIEW_REQUIRED' && !event.reviewed_at).length;
  const anomalies = events.filter(event => event.ml_signal === 'ANOMALY').length;
  const search = query.trim().toLocaleLowerCase('tr-TR');
  const visible = events.filter(event =>
    (!onlyHighRisk || event.score >= 90) &&
    (!onlyPending || (event.action_type === 'REVIEW_REQUIRED' && !event.reviewed_at)) &&
    [event.comm, event.pid, event.behavior, event.mitre, event.chain].join(' ')
      .toLocaleLowerCase('tr-TR').includes(search)
  );
  const selected = visible.find(event => event.id === selectedId) || visible[0];

  async function markReviewed(submission) {
    submission.preventDefault();
    const id = selected.id;
    setReviewing(true);
    setReviewError(null);

    try {
      const response = await fetch(new URL('/events/' + id + '/review', api), {
        method: 'PUT',
        headers: { Authorization: 'Bearer ' + reviewToken },
      });
      if (response.status === 401) throw new Error('İnceleme anahtarı geçersiz.');
      if (response.status === 503) throw new Error('İnceleme yetkisi sunucuda yapılandırılmamış.');
      if (!response.ok) throw new Error('İnceleme kaydedilemedi.');
      const review = await response.json();
      setEvents(previous => previous.map(event =>
        event.id === id ? { ...event, reviewed_at: review.reviewed_at } : event
      ));
    } catch (error) {
      setReviewError({ id, message: error.message });
    } finally {
      setReviewToken('');
      setReviewing(false);
    }
  }

  return (
    <main className="sentinel">
      <header className="masthead">
        <div className="brand"><span className="brand-mark"><Shield size={21} /></span> SENTINEL</div>
        <span className={'connection ' + (connection === 'Canlı' ? 'online' : '')} role="status"><Radio size={14} /> {connection}</span>
      </header>

      <section className="overview">
        <div className="eyebrow">LINUX UÇ NOKTA İZLEME</div>
        <h1>Olay gözetimi<span>.</span></h1>
        <p>Süreç davranışlarını izle, risk sinyallerini incele.</p>
        <div className="metrics" aria-label="Son 100 olayın özeti">
          <Metric icon={Activity} label="Son olaylar" value={events.length} />
          <Metric icon={ArrowUpRight} label="Yüksek risk" value={highRisk} />
          <Metric icon={Fingerprint} label="ML anomalisi" value={anomalies} />
          <Metric icon={Shield} label="İnceleme bekleyen" value={pending} />
        </div>
      </section>

      <section className="workspace" aria-label="Olay inceleme">
        <div className="feed">
          <div className="section-heading"><h2>Olay akışı</h2><span>{visible.length} kayıt</span></div>
          <div className="filters">
            <label className="search"><Search size={16} /><input aria-label="Olay ara" placeholder="Süreç, PID veya MITRE ara" value={query} onChange={event => setQuery(event.target.value)} /></label>
            <button className="filter" type="button" aria-pressed={onlyHighRisk} onClick={() => setOnlyHighRisk(!onlyHighRisk)}>Yüksek risk</button>
            <button className="filter" type="button" aria-pressed={onlyPending} onClick={() => setOnlyPending(!onlyPending)}>İnceleme bekleyen</button>
          </div>
          <div className="event-list">
            {visible.length === 0 && <p className="empty">{events.length ? 'Filtreye uyan olay yok.' : 'Henüz olay alınmadı.'}</p>}
            {visible.map(event => (
              <button type="button" className="event-row" key={event.id} aria-pressed={selected?.id === event.id} onClick={() => setSelectedId(event.id)}>
                <Terminal size={17} />
                <span className="row-name"><strong>{event.comm}</strong><small>PID {event.pid} · #{event.id}</small></span>
                <span className={'score ' + (event.score >= 90 ? 'high' : '')}>{event.score}<small>/100</small></span>
              </button>
            ))}
          </div>
        </div>

        <aside className="detail">
          <div className="section-heading"><h2>Olay ayrıntısı</h2>{selected && <span>#{selected.id}</span>}</div>
          {selected ? <>
            <div className="detail-title"><h3>{selected.comm}</h3><p>{timestamp(selected.ts)}</p></div>
            <dl>
              <div><dt>Davranış</dt><dd>{selected.behavior || '—'}</dd></div>
              <div><dt>MITRE ATT&CK</dt><dd>{selected.mitre || '—'}</dd></div>
              <div><dt>Durum</dt><dd>{selected.reviewed_at ? 'İncelendi' : statusLabels[selected.action_type] || selected.action_type || '—'}</dd></div>
            </dl>
            {selected.reviewed_at && <p className="review-time">İnceleme zamanı {timestamp(selected.reviewed_at)}</p>}
            {selected.action_type === 'REVIEW_REQUIRED' && !selected.reviewed_at && (
              <form className="review-form" onSubmit={markReviewed}>
                <label htmlFor="review-token">İnceleme anahtarı</label>
                <input id="review-token" type="password" autoComplete="off" value={reviewToken} onChange={event => setReviewToken(event.target.value)} required />
                <button type="submit" className="filter" disabled={reviewing}>{reviewing ? 'Kaydediliyor…' : 'İncelendi olarak işaretle'}</button>
                {reviewError?.id === selected.id && <p role="alert">{reviewError.message}</p>}
              </form>
            )}
            <h4>Süreç zinciri</h4><p className="chain">{selected.chain || '—'}</p>
            <h4>Model özeti</h4>
            <p className="analysis">{selected.ai === 'PENDING' ? 'Analiz bekleniyor…' : selected.ai === 'UNAVAILABLE' || !selected.ai ? 'Model özeti alınamadı.' : selected.ai}</p>
          </> : <p className="empty">Bir olay geldiğinde ayrıntıları burada görünür.</p>}
        </aside>
      </section>
    </main>
  );
}

function Metric({ icon: Icon, label, value }) {
  return <div className="metric"><Icon size={19} /><span>{label}</span><strong>{value}</strong></div>;
}

export default App;
