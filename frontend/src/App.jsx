import { useState, useEffect } from "react";
import api from './api/axiosInstance'


function App() {

  const [message, setMessage] = useState("")

  // automatic csrf token initialization on initial load
  useEffect(() => {

    async function initializeCSRF() {

      try {

        await api.get('/csrf-token')

        console.log("CSRF token initialized successfully")

      } catch (error) {

        console.log('CSRF initialization failed:', error)
      }
    }

    initializeCSRF()
  }, [])


  // async function testConnection() {

  //   try {

  //     const response = await api.get('/csrf-token')

  //     console.log(response.data)

  //     setMessage("Successfully connected to Flask!")

  //   } catch (error) {

  //     console.log(error)

  //     setMessage("Could not connect to Flask.")
  //   }
  // }

  // register function
  async function registerUser() {

    try {

      const response = await api.post('/register', {
        name: 'Test User',
        email: 'csrf_test_2027@example.com',
        password: 'test@123'
      })

      console.log(response.data)

      setMessage("Registration successful!")

    } catch (error) {

      console.log(error.response?.data)

      setMessage("Registration failed.")
    }
  }

  return (

    <div>

      <h1>React + Flask Integration</h1>

      {/* <button onClick={testConnection}>
        Test Flask Connection
      </button> <br /> */}

      <button onClick={registerUser}>
        Test Registration
      </button>

      <p>{message}</p>
    </div>
  )
}

export default App