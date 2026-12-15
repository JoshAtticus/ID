<script lang="ts">
  import type { Snippet } from 'svelte';

  interface Props {
    variant?: 'filled' | 'tonal' | 'outlined' | 'text' | 'danger';
    type?: 'button' | 'submit' | 'reset';
    disabled?: boolean;
    loading?: boolean;
    fullWidth?: boolean;
    onclick?: (e: MouseEvent) => void;
    children: Snippet;
  }

  let {
    variant = 'filled',
    type = 'button',
    disabled = false,
    loading = false,
    fullWidth = false,
    onclick,
    children
  }: Props = $props();
</script>

<button
  {type}
  class="m3-btn m3-btn-{variant}"
  class:full-width={fullWidth}
  disabled={disabled || loading}
  {onclick}
>
  {@render children()}
  {#if loading}
    <span class="btn-spinner" aria-hidden="true"></span>
  {/if}
</button>

<style>
  .m3-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 8px;
    font-family: var(--md-sys-typescale-font);
    font-size: 14px;
    font-weight: 600;
    letter-spacing: 0.01em;
    padding: 12px 24px;
    border-radius: var(--md-sys-shape-corner-full);
    border: none;
    cursor: pointer;
    white-space: nowrap;
    transition:
      border-radius 0.22s var(--md-sys-motion-spring-fast),
      transform 0.2s var(--md-sys-motion-spring-fast),
      background-color 0.2s var(--md-sys-motion-emphasized),
      box-shadow 0.2s var(--md-sys-motion-emphasized),
      border-color 0.2s var(--md-sys-motion-emphasized);
  }

  .m3-btn.full-width {
    width: 100%;
  }

  .m3-btn:active:not(:disabled) {
    border-radius: 14px;
    transform: scale(0.97);
  }

  .m3-btn:disabled {
    opacity: 0.45;
    cursor: not-allowed;
  }

  .m3-btn-filled {
    background-color: var(--md-sys-color-primary);
    color: var(--md-sys-color-on-primary);
  }

  .m3-btn-filled:hover:not(:disabled) {
    background-color: #bcd4fb;
    box-shadow: 0 4px 16px rgba(168, 199, 250, 0.28);
  }

  .m3-btn-tonal {
    background-color: var(--md-sys-color-secondary-container);
    color: var(--md-sys-color-on-secondary-container);
  }

  .m3-btn-tonal:hover:not(:disabled) {
    background-color: #4a5469;
  }

  .m3-btn-outlined {
    background-color: transparent;
    color: var(--md-sys-color-primary);
    border: 1px solid var(--md-sys-color-outline);
  }

  .m3-btn-outlined:hover:not(:disabled) {
    background-color: rgba(168, 199, 250, 0.1);
    border-color: var(--md-sys-color-primary);
  }

  .m3-btn-text {
    background-color: transparent;
    color: var(--md-sys-color-primary);
    padding: 10px 16px;
  }

  .m3-btn-text:hover:not(:disabled) {
    background-color: rgba(168, 199, 250, 0.1);
  }

  .m3-btn-danger {
    background-color: var(--md-sys-color-error-container);
    color: var(--md-sys-color-on-error-container);
  }

  .m3-btn-danger:hover:not(:disabled) {
    background-color: #b0181f;
  }

  .btn-spinner {
    width: 14px;
    height: 14px;
    border: 2px solid currentColor;
    border-top-color: transparent;
    border-radius: 50%;
    animation: m3Spin 0.65s linear infinite;
  }
</style>
