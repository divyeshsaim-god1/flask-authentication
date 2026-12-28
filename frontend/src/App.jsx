import { useState } from "react";

function App() {
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')

  return (
    <div>
      <h1>Login Page</h1>

    <div>
      <label>Email:</label>
      <input type="email" value={email} onChange={(event) => setEmail(event.target.value)} placeholder="Enter your email" />
      </div>

      <div>
        <label>Password:</label>
        <input type="password" value={password} onChange={(event) => setPassword(event.target.value)} placeholder="enter password" />
      </div>

      <h3>Your email: {email}</h3>
      <h3>Password: {password}</h3>
    </div>
  )
}


export default App