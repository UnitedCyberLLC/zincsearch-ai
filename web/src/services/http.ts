import store from "../store";
import router from "../router";
import axios from "axios";
import { Notify } from "quasar";
import { requestSettled, requestStarted } from "../utils/busy";

const http = () => {
  var instance = axios.create({
    // timeout: 10000,
    baseURL: store.state.API_ENDPOINT,
    // The login session is an HttpOnly cookie, so no credential is held by the
    // page. The header marks requests as coming from the console: the server
    // requires it on state-changing, cookie-authenticated requests.
    withCredentials: true,
    headers: {
      "X-Requested-With": "KubeSearch",
    },
  });

  instance.interceptors.request.use(function (config) {
    requestStarted();
    return config;
  });

  instance.interceptors.response.use(
    function (response) {
      requestSettled();
      return response;
    },
    function (error) {
      requestSettled();
      if (error && error.response && error.response.status) {
        switch (error.response.status) {
          case 400:
            Notify.create({
              position: "bottom-right",
              progress: true,
              multiLine: true,
              color: "red-5",
              textColor: "white",
              icon: "warning",
              message: JSON.stringify(
                error.response.data["error"] || "Bad Request"
              ),
            });
            break;
          case 401:
            Notify.create({
              position: "bottom-right",
              progress: true,
              multiLine: true,
              color: "red-5",
              textColor: "white",
              icon: "warning",
              message: error.response.data["error"] || "Invalid credentials",
            });
            store.dispatch("logout");
            router.replace({
              name: "login",
              query: { redirect: router.currentRoute.value.fullPath },
            });
            break;
          case 403:
            Notify.create({
              position: "bottom-right",
              progress: true,
              multiLine: true,
              color: "red-5",
              textColor: "white",
              icon: "warning",
              message: error.response.data["error"] || "No Permission",
            });
            break;

          case 404:
            Notify.create({
              position: "bottom-right",
              progress: true,
              multiLine: true,
              color: "red-5",
              textColor: "white",
              icon: "warning",
              message: error.response.data["error"] || "Not Found",
            });
            break;
          case 500:
            Notify.create({
              position: "bottom-right",
              progress: true,
              multiLine: true,
              color: "red-5",
              textColor: "white",
              icon: "warning",
              message: JSON.stringify(
                error.response.data["error"] || "Internal ServerError"
              ),
            });
            break;
          default:
          // noop
        }
      }
      return Promise.reject(error);
    }
  );

  return instance;
};

export default http;
