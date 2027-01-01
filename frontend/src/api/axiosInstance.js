
import axios from 'axios'


// Axios instance configuration

const api = axios.create({

  baseURL: 'http://localhost:5000/api',

  timeout: 5000,

  withCredentials: true,

  headers: {
    'Content-Type': 'application/json'
  }

})

// cookie reading helper function
function getCookie(name) {
  
  const cookies = document.cookie.split(';')

  for (let cookie of cookies) {
    const [key, ...valueParts] = cookie.trim().split('=')

    if (key === name) {
      return decodeURIComponent(valueParts.join('='))
    }
  }

  return null
}


// REQUEST INTERCEPTOR

api.interceptors.request.use(

  (config) => {

    const method = config.method?.toLowerCase()

    const csrfRequiredMethods = [
      'post', 'put', 'patch', 'delete'
    ]

    if (csrfRequiredMethods.includes(method)) {

      const csrfToken = getCookie('csrf_token')

      if (csrfToken) {
        config.headers['X-CSRF-Token'] = csrfToken
      }
    }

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
