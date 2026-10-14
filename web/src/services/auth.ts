import axios from "axios";
import http from "./http";
import store from "../store";

var auth = {
  login: (data: { _id: string; password: string }) => {
    return http().post("/api/login", data);
  },
  logout: () => {
    return http().post("/api/logout");
  },
  // Asks the server whether the session cookie is still valid. It bypasses the
  // shared client so an expired session is a normal answer, not an error toast.
  session: () => {
    return axios.get(store.state.API_ENDPOINT + "/api/session", {
      withCredentials: true,
      validateStatus: () => true,
      headers: { "X-Requested-With": "KubeSearch" },
    });
  },
};

export default auth;
