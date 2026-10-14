import axios from "axios";

// Component tests mount views that call the API on creation. Nothing should
// reach the network from a unit test, so requests stay pending instead of
// failing with an error object that vitest cannot serialize.
axios.defaults.adapter = () => new Promise(() => {});
