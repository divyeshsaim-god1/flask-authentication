

import axios from 'axios'

const api = axios.create({

  baseURL: 'http://localhost:5000/api',

  timeout: 5000,

  withCredentials: true,

  headers: {
    'Content-Type': 'application/json'
  }

})

// REQUEST INTERCEPTOR

api.interceptors.request.use(

  (config) => {

    console.log("Request:", config.method, config.url)

    return config

  },

  (error) => {

    return Promise.reject(error)

  }

)


// RESPONSE INTERCEPTOR

api.interceptors.response.use(

  (response) => {

    console.log("Response status:", response.status)

    return response

  },

  (error) => {

    console.log("Request failed:", error.message)

    return Promise.reject(error)

  }

)

export default api
