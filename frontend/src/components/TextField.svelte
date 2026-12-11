<script lang="ts">
  interface Props {
    id?: string;
    label: string;
    type?: string;
    value: string;
    error?: string;
    success?: string;
    required?: boolean;
    disabled?: boolean;
    maxlength?: number;
    autocomplete?: string;
    placeholder?: string;
    oninput?: (e: Event) => void;
    onkeydown?: (e: KeyboardEvent) => void;
  }

  let {
    id,
    label,
    type = 'text',
    value = $bindable(''),
    error = '',
    success = '',
    required = false,
    disabled = false,
    maxlength,
    autocomplete,
    placeholder = ' ',
    oninput,
    onkeydown
  }: Props = $props();
</script>

<div class="field-wrap">
  <div class="input-group">
    <input
      {id}
      {type}
      bind:value
      {required}
      {disabled}
      {maxlength}
      autocomplete={autocomplete as any}
      {placeholder}
      class:error={!!error}
      class:success={!!success}
      {oninput}
      {onkeydown}
    />
    <label for={id}>{label}</label>
  </div>
  {#if error}
    <div class="helper error-text">{error}</div>
  {:else if success}
    <div class="helper success-text">{success}</div>
  {/if}
</div>

<style>
  .field-wrap {
    width: 100%;
    text-align: left;
  }

  .input-group {
    position: relative;
  }

  input {
    width: 100%;
    padding: 15px 16px;
    border: 1.5px solid var(--md-sys-color-outline-variant);
    border-radius: var(--md-sys-shape-corner-medium);
    font-family: var(--md-sys-typescale-font);
    font-size: 16px;
    color: var(--md-sys-color-on-surface);
    outline: none;
    background-color: var(--md-sys-color-surface-container-high);
    transition:
      border-color 0.2s var(--md-sys-motion-emphasized),
      box-shadow 0.2s var(--md-sys-motion-emphasized),
      background-color 0.2s;
  }

  input:hover:not(:disabled) {
    border-color: var(--md-sys-color-outline);
  }

  input:focus {
    border-color: var(--md-sys-color-primary);
    box-shadow: 0 0 0 3px rgba(168, 199, 250, 0.18);
    background-color: var(--md-sys-color-surface-container-highest);
  }

  input.error {
    border-color: var(--md-sys-color-error);
    animation: m3Shake 0.3s;
  }

  input.error:focus {
    box-shadow: 0 0 0 3px rgba(255, 180, 171, 0.22);
  }

  input.success {
    border-color: var(--md-sys-color-success);
  }

  label {
    position: absolute;
    left: 14px;
    top: 50%;
    transform: translateY(-50%);
    color: var(--md-sys-color-on-surface-variant);
    transition: 0.2s var(--md-sys-motion-emphasized) all;
    pointer-events: none;
    font-size: 15px;
  }

  input:focus + label,
  input:not(:placeholder-shown) + label,
  input[type='date'] + label {
    top: 0;
    background-color: var(--md-sys-color-surface-container);
    padding: 0 6px;
    border-radius: 6px;
    font-size: 12px;
    font-weight: 600;
    color: var(--md-sys-color-primary);
  }

  input.error + label {
    color: var(--md-sys-color-error);
  }

  .helper {
    font-size: 13px;
    font-weight: 500;
    margin-top: 6px;
    padding-left: 4px;
  }

  .error-text {
    color: var(--md-sys-color-error);
  }

  .success-text {
    color: var(--md-sys-color-success);
  }
</style>
