import {useState, useEffect } from "react";
import api from './api/axiosInstance';


function App() {

  const [message, setMessage] = useState("");
  const [loading, setLoading] = useState(false);

  // Registration form states
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");


  // Automatic CSRF token initialization
  useEffect(() => {

    async function initializeCSRF() {

      try {

        await api.get('/csrf-token');

        console.log("CSRF token initialized successfully");

      } catch (error) {
        console.log("CSRF initialization failed:", error);

      }
    }

    initializeCSRF();
  }, []);

  // Registration function
  async function registerUser(event) {

    event.preventDefault();

    setLoading(true);

    try {

      const response = await api.post('/register', {
        name: name,
        email: email,
        password: password
      });

      console.log(response.data);

      setMessage("Registration successful!");

      setName("");
      setEmail("");
      setPassword("");

    } catch (error) {
      console.log(error.response?.data);

      const errorMessage = error.response?.data?.error || "Something went wrong. Please try again.";

      setMessage(errorMessage);

    } finally {
      setLoading(false);
    }
  }

  return (
    <div>

      <h1>Create an Account</h1>

      <form onSubmit={registerUser}>

        <div>
          <label>Name:</label>

          <input
           type="text" 
           value={name}
           onChange={(event) => setName(event.target.value)}
           required
          />
        </div> <br />

        <div>
          <label>Email:</label>

          <input 
            type="email"
            value={email}
            onChange={(event) => setEmail(event.target.value)}
            required
          />
        </div>
        <br />

        <div>

          <label>Password:</label>

          <input
            type="password"
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            required
          />
        </div>
        <br />

        <button type="submit" disabled={loading}>
          {loading ? "Registering..." : "Register"}
        </button>
      </form>

      <p>{message}</p>
    </div>
  );
}

export default App;