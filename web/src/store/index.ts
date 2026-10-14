import { createStore } from "vuex";

export default createStore({
  state: {
    API_ENDPOINT: "http://localhost:4080",
    // Global time range shared by the top bar, Overview, and Discover.
    timeRange: localStorage.getItem("ks-range") || "6h",
    user: {
      isLoggedIn: false,
      _id: "",
      name: "",
      email: "",
      role: "",
    },
  },
  mutations: {
    login(state, payload) {
      if (payload && payload._id) {
        state.user.isLoggedIn = true;
        state.user._id = payload._id;
        state.user.name = payload.name || payload._id;
        state.user.role = payload.role;
      }
    },
    logout(state) {
      state.user.isLoggedIn = false;
      state.user._id = "";
      state.user.name = "";
      state.user.role = "";
    },
    endpoint(state, payload) {
      state.API_ENDPOINT = payload;
    },
    timeRange(state, payload) {
      state.timeRange = payload;
      localStorage.setItem("ks-range", payload);
    },
  },
  actions: {
    login(context, payload) {
      context.commit("login", payload);
    },
    logout(context) {
      context.commit("logout");
    },
    endpoint(context, payload) {
      context.commit("endpoint", payload);
    },
    timeRange(context, payload) {
      context.commit("timeRange", payload);
    },
  },
  modules: {},
});
