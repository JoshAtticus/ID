<script lang="ts">
  interface Props {
    size?: number;
  }
  let { size = 28 }: Props = $props();
</script>

<span class="spinner" style="width: {size}px; height: {size}px;" aria-label="Loading"></span>

<style>
  .spinner {
    display: inline-block;
    border: 3px solid rgba(168, 199, 250, 0.22);
    border-top-color: var(--md-sys-color-primary);
    border-radius: 50%;
    animation: m3Spin 0.8s linear infinite;
  }
</style>
