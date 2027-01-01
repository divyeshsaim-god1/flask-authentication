import { useState } from "react";
import api from './api/axiosInstance'


function App() {

  const [message, setMessage] = useState("")

  async function testConnection() {

    try {

      const response = await api.get('/csrf-token')

      console.log(response.data)

      setMessage("Successfully connected to Flask!")

    } catch (error) {

      console.log(error)

      setMessage("Could not connect to Flask.")
    }
  }

  return (

    <div>

      <h1>React + Flask Integration</h1>

      <button onClick={testConnection}>
        Test Flask Connection
      </button>

      <p>{message}</p>
    </div>
  )
}

export default App