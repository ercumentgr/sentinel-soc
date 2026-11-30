import { act, fireEvent, render, screen, within } from '@testing-library/react';
import App from './App';

test('filters the feed and applies model analysis to the matching event ID', async () => {
  const OriginalSocket = global.WebSocket;
  let socket;
  global.WebSocket = class {
    constructor() { socket = this; }
    close() {}
  };

  try {
    render(<App />);
    const first = { id: 1, pid: 42, comm: 'worker', score: 15, ai: 'PENDING' };
    const second = { id: 2, pid: 42, comm: 'shell', score: 95, ai: 'PENDING' };
    act(() => {
      for (const event of [first, second]) {
        socket.onmessage({ data: JSON.stringify({ type: 'event', event }) });
      }
      socket.onmessage({ data: JSON.stringify({ type: 'analysis', id: 2, ai: 'İncele' }) });
    });

    const detail = within(screen.getByRole('complementary'));
    expect(detail.getByText('İncele')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /worker/i }));
    expect(detail.getByText('Analiz bekleniyor…')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Yüksek risk' }));
    expect(screen.queryByRole('button', { name: /worker/i })).not.toBeInTheDocument();
    expect(detail.getByText('İncele')).toBeInTheDocument();
  } finally {
    global.WebSocket = OriginalSocket;
  }
});

test('updates the review queue when another panel marks an event reviewed', () => {
  const OriginalSocket = global.WebSocket;
  let socket;
  global.WebSocket = class {
    constructor() { socket = this; }
    close() {}
  };

  try {
    render(<App />);
    const event = { id: 7, pid: 42, comm: 'reader', score: 95, action_type: 'REVIEW_REQUIRED' };
    act(() => socket.onmessage({ data: JSON.stringify({ type: 'event', event }) }));
    expect(screen.getByRole('button', { name: 'İncelendi olarak işaretle' })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'İnceleme bekleyen' }));
    act(() => socket.onmessage({ data: JSON.stringify({
      type: 'review', id: 7, reviewed_at: '2026-11-30T10:00:00+00:00',
    }) }));
    expect(screen.getByText('Filtreye uyan olay yok.')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'İnceleme bekleyen' }));
    expect(screen.getByText('İncelendi')).toBeInTheDocument();
  } finally {
    global.WebSocket = OriginalSocket;
  }
});
