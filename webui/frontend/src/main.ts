import { createApp } from 'vue'
import { createPinia } from 'pinia'
import { createRouter, createWebHistory } from 'vue-router'
import App from './App.vue'
import HomeView from './views/HomeView.vue'
import SessionView from './views/SessionView.vue'
import KnowledgeBaseView from './views/KnowledgeBaseView.vue'
import WriteupView from './views/WriteupView.vue'
import AttachmentsView from './views/AttachmentsView.vue'
import DiagnosticsView from './views/DiagnosticsView.vue'
import CheckpointsView from './views/CheckpointsView.vue'
import './style.css'

const router = createRouter({
  history: createWebHistory(),
  routes: [
    { path: '/', component: HomeView },
    { path: '/session/:id', component: SessionView },
    { path: '/kb', component: KnowledgeBaseView },
    { path: '/writeups', component: WriteupView },
    { path: '/writeups/:filename', component: WriteupView },
    { path: '/attachments', component: AttachmentsView },
    { path: '/diagnostics', component: DiagnosticsView },
    { path: '/checkpoints', component: CheckpointsView },
    { path: '/:pathMatch(.*)*', redirect: '/' },
  ],
})

const app = createApp(App)
app.use(createPinia())
app.use(router)
app.mount('#app')
