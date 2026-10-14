<template>
  <router-view></router-view>
</template>

<script lang="ts">
// The API endpoint and the login session are resolved in main.ts before the
// app mounts, so deep links render for signed-in users without a flash of the
// login page.
export default {
  name: "App",
};
</script>
