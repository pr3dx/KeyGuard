import axios from 'axios';

const api = axios.create({
    baseURL: '/api',
    timeout: 60000,
})

export async function scanENV(content) {
    const { data } = await api.post('/scan', { content })
    return data
}

export async function getRemediation({ var_name, key_name, service, severity, leak_sources  }) {
    const { data } = await api.post('/remediation', {
        var_name,
        key_name,
        service,
        severity,
        leak_sources: leak_sources.map(s => s.site), 
    })
    return data
}