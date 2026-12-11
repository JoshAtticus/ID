// History API router for Svelte 5 — preserves real URLs on refresh

class RouterState {
  pathname = $state(window.location.pathname);
  search = $state(window.location.search);

  constructor() {
    window.addEventListener('popstate', () => {
      this.pathname = window.location.pathname;
      this.search = window.location.search;
    });
  }

  navigate(to: string, options: { replace?: boolean } = {}) {
    const url = new URL(to, window.location.origin);
    if (url.origin !== window.location.origin) {
      window.location.href = to;
      return;
    }
    if (options.replace) {
      window.history.replaceState({}, '', url.pathname + url.search + url.hash);
    } else {
      window.history.pushState({}, '', url.pathname + url.search + url.hash);
    }
    this.pathname = url.pathname;
    this.search = url.search;
    window.scrollTo({ top: 0, behavior: 'instant' });
  }

  get params(): URLSearchParams {
    return new URLSearchParams(this.search);
  }
}

export const router = new RouterState();
