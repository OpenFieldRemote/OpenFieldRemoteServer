package relay

// WatchOnline registers a one-shot listener atomically with checking the
// current state. Callers must authorize both subscription and delivery.
func (h *Hub) WatchOnline(id string) (<-chan struct{}, func()) {
	ch := make(chan struct{})
	h.mu.Lock()
	defer h.mu.Unlock()
	if agent := h.devices[id]; agent != nil && !agent.closed.Load() {
		close(ch)
		return ch, func() {}
	}
	if h.onlineWaiters == nil {
		h.onlineWaiters = make(map[string]map[chan struct{}]struct{})
	}
	if h.onlineWaiters[id] == nil {
		h.onlineWaiters[id] = make(map[chan struct{}]struct{})
	}
	h.onlineWaiters[id][ch] = struct{}{}
	return ch, func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		delete(h.onlineWaiters[id], ch)
		if len(h.onlineWaiters[id]) == 0 {
			delete(h.onlineWaiters, id)
		}
	}
}

func (h *Hub) notifyOnline(agent *agentSession) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.devices[agent.id] != agent || agent.closed.Load() {
		return
	}
	for ch := range h.onlineWaiters[agent.id] {
		close(ch)
	}
	delete(h.onlineWaiters, agent.id)
}
