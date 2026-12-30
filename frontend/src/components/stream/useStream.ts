import { useEffect, useState } from "react";
import { PacketBuffer } from "./packets";

// Keep the session across page navigation without re-rendering for every packet.
const buffer = new PacketBuffer();
let socket: WebSocket | undefined;
let retryAt = 0;
const second = () => Math.floor(Date.now() / 1000);

function connect() {
  if (socket || Date.now() < retryAt) return;
  const url = `${location.protocol === "https:" ? "wss:" : "ws:"}//${location.host}/ws/console`;
  const token = localStorage.getItem("leetha_token");
  const ws = token ? new WebSocket(url, [`auth.${token}`, "leetha-v1"]) : new WebSocket(url);
  socket = ws;
  ws.onmessage = event => {
    try {
      const data = JSON.parse(event.data);
      if (!data?.protocol || typeof data.protocol !== "string" || data.type) return;
      buffer.add(data, second());
    } catch { /* Skip malformed frames. */ }
  };
  ws.onclose = () => {
    socket = undefined;
    retryAt = Date.now() + 3000;
  };
}

export function useStream() {
  const [live, setLive] = useState(() => buffer.snapshot(second()));
  const [frozen, freeze] = useState<typeof live | null>(null);
  const [status, setStatus] = useState("Connecting");

  useEffect(() => {
    function update() {
      connect();
      setStatus(socket?.readyState === WebSocket.OPEN ? "Connected" : retryAt ? "Reconnecting" : "Connecting");
      const now = second();
      setLive(last => last.total === buffer.total && last.now === now ? last : buffer.snapshot(now));
    }
    update();
    const timer = setInterval(update, 500);
    return () => clearInterval(timer);
  }, []);

  function clear() {
    buffer.clear();
    const empty = buffer.snapshot(second());
    setLive(empty);
    if (frozen) freeze(empty);
  }

  return {
    view: frozen ?? live, status, paused: !!frozen, pending: frozen ? live.total - frozen.total : 0,
    pause: () => freeze(frozen ?? live),
    resume: () => { setLive(buffer.snapshot(second())); freeze(null); },
    clear,
  };
}
