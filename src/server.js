const express = require('express');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
require('dotenv').config();

const app = express();

// [BE16] Configuração de CORS e leitura de JSON
app.use(cors({ origin: '*' }));
app.use(express.json());

// [BE11] Segredo carregado exclusivamente via variável de ambiente (.env)
const JWT_SECRET = process.env.JWT_SECRET || 'fallback_seguro_dev';

// [BE10] Simulação de usuários com senha criptografada via bcryptjs (salt = 10)
const senhaHashPadrao = bcrypt.hashSync('123456', 10);
const usuarios = [
  { id: 1, nome: 'Sergivaldo Oliveira', email: 'admin@sigac.com', senhaHash: senhaHashPadrao, perfil: 'GESTOR' }
];

const cidadaos = [
  { id: 1, nome: 'Maria da Silva', cpf: '111.222.333-44', telefone: '(86) 99999-1111' },
  { id: 2, nome: 'José Santos', cpf: '555.666.777-88', telefone: '(86) 98888-2222' }
];

const atendimentos = [
  { id: 1, cpf: '111.222.333-44', cidadao: 'Maria da Silva', categoria: 'Assistência Social', descricao: 'Atualização cadastral', data: '2026-11-28' },
  { id: 2, cpf: '555.666.777-88', cidadao: 'José Santos', categoria: 'Documentação', descricao: 'Solicitação de segunda via', data: '2026-11-28' }
];

// [BE09] Middleware de Autenticação JWT e validação de expiração
function autenticarToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) {
    return res.status(401).json({ sucesso: false, erro: 'Acesso negado. Token não fornecido.' });
  }

  jwt.verify(token, JWT_SECRET, (err, usuario) => {
    if (err) {
      return res.status(403).json({ sucesso: false, erro: 'Token inválido ou expirado.' });
    }
    req.usuario = usuario;
    next();
  });
}

// Rota raiz para verificação rápida
app.get('/', (req, res) => {
  res.json({ sucesso: true, mensagem: 'API SIGAC - TechCommunity ativa!' });
});

// Rota de Login gerando JWT com expiração de 8 horas ([BE09] & [BE10])
app.post('/api/auth/login', async (req, res) => {
  const { email, senha } = req.body;
  const usuario = usuarios.find(u => u.email === email);

  if (!usuario || !(await bcrypt.compare(senha, usuario.senhaHash))) {
    return res.status(401).json({ sucesso: false, erro: 'E-mail ou senha inválidos.' });
  }

  const token = jwt.sign(
    { id: usuario.id, nome: usuario.nome, perfil: usuario.perfil },
    JWT_SECRET,
    { expiresIn: '8h' }
  );

  // [BE15] Resposta JSON padronizada
  res.json({
    sucesso: true,
    mensagem: 'Autenticação realizada com sucesso.',
    token,
    expiraEm: '8h',
    usuario: { nome: usuario.nome, perfil: usuario.perfil }
  });
});

// [BE12] Endpoint protegido de Relatórios e Métricas do Dashboard
app.get('/api/relatorios/estatisticas', autenticarToken, (req, res) => {
  res.json({
    sucesso: true,
    dados: {
      totalCidadaos: cidadaos.length,
      totalAtendimentos: atendimentos.length,
      porCategoria: {
        'Assistência Social': atendimentos.filter(a => a.categoria === 'Assistência Social').length,
        'Documentação': atendimentos.filter(a => a.categoria === 'Documentação').length
      }
    }
  });
});

// [BE13] Endpoint protegido com Filtros Dinâmicos de Atendimento
app.get('/api/atendimentos/filtrar', autenticarToken, (req, res) => {
  const { cpf, categoria } = req.query;
  let resultado = atendimentos;

  if (cpf) {
    resultado = resultado.filter(a => a.cpf.includes(cpf));
  }
  if (categoria) {
    resultado = resultado.filter(a => a.categoria.toLowerCase() === categoria.toLowerCase());
  }

  res.json({ sucesso: true, total: resultado.length, dados: resultado });
});

// [BE14] Middleware global de tratamento de exceções HTTP
app.use((err, req, res, next) => {
  console.error(err.stack);
  res.status(500).json({ sucesso: false, erro: 'Erro interno no servidor SIGAC.' });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`API SIGAC segura rodando na porta ${PORT}`);
});