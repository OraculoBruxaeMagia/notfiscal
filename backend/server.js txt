require('dotenv').config();
const express = require('express');
const cors = require('cors');
const https = require('https');
const fs = require('fs');
const zlib = require('zlib');
const forge = require('node-forge');
const { SignedXml } = require('xml-crypto');
const axios = require('axios');

const app = express();
const PORT = process.env.PORT || 10000;

// ========== CONFIGURAÇÃO ==========
const CORS_ORIGIN = process.env.CORS_ORIGIN || '*';
const API_NFSE_HOMOLOGACAO = 'https://nfse.gov.br/nfse/v1/dps';
const API_NFSE_PRODUCAO = 'https://nfse.gov.br/nfse/v1/dps';
const TIMEOUT_MS = 60000; // 60s para cold start

// Middleware
app.use(cors({ origin: CORS_ORIGIN, methods: ['GET', 'POST'] }));
app.use(express.json({ limit: '5mb' }));

// ========== VALIDAÇÕES ==========

function limparDocumento(doc) {
  return doc ? doc.replace(/\D/g, '') : '';
}

function validarCamposObrigatorios(dados) {
  const erros = [];
  if (!dados.prestador || !dados.prestador.cnpj) erros.push('CNPJ do prestador é obrigatório');
  if (!dados.prestador.razaoSocial) erros.push('Razão social do prestador é obrigatória');
  if (!dados.prestador.municipioIbge || dados.prestador.municipioIbge.length !== 7) erros.push('Código IBGE do prestador deve ter 7 dígitos');
  if (!dados.servico || !dados.servico.descricao) erros.push('Descrição do serviço é obrigatória');
  if (!dados.servico.valor || Number(dados.servico.valor) <= 0) erros.push('Valor do serviço deve ser maior que zero');
  if (!dados.competencia || !/^\d{4}-\d{2}$/.test(dados.competencia)) erros.push('Competência deve estar no formato AAAA-MM');
  return erros;
}

function montarBlocoTomador(documento, razaoSocial, endereco) {
  const docLimpo = limparDocumento(documento);
  let tomadorXML = '';
  
  if (razaoSocial) tomadorXML += `<xNome>${razaoSocial}</xNome>`;
  
  if (docLimpo.length === 14) {
    tomadorXML += `<CNPJ>${docLimpo}</CNPJ>`;
  } else if (docLimpo.length === 11) {
    tomadorXML += `<CPF>${docLimpo}</CPF>`;
  }
  // Sem documento: omitir CPF/CNPJ inteiro

  if (endereco) {
    if (endereco.logradouro) tomadorXML += `<Endereco><xLgr>${endereco.logradouro}</xLgr>`;
    if (endereco.numero) tomadorXML += `<nro>${endereco.numero}</nro>`;
    if (endereco.bairro) tomadorXML += `<xBairro>${endereco.bairro}</xBairro>`;
    if (endereco.municipioIbge && endereco.municipioIbge.length === 7) tomadorXML += `<cMun>${endereco.municipioIbge}</cMun>`;
    if (endereco.uf) tomadorXML += `<UF>${endereco.uf}</UF>`;
    tomadorXML += '</Endereco>';
  }

  return tomadorXML ? `<toma>${tomadorXML}</toma>` : '';
}

function gerarChaveAcesso() {
  const aleatorio = Math.random().toString(36).substring(2, 18).toUpperCase();
  return `DPS${aleatorio}`;
}

// ========== GERAÇÃO DO XML DPS ==========

function gerarXMLDPS(dados) {
  const chaveAcesso = gerarChaveAcesso();
  const tomadorXML = montarBlocoTomador(
    dados.tomador?.documento,
    dados.tomador?.razaoSocial,
    dados.tomador?.endereco
  );

  // Montagem do XML — SEM tags vazias
  let xml = `<?xml version="1.0" encoding="UTF-8"?>
<DPS xmlns="http://www.sped.fazenda.gov.br/nfse/dps/v1" Id="${chaveAcesso}">
  <infDPS Id="${chaveAcesso}">
    <ide>
      <cUF>${dados.ufPrestador || '43'}</cUF>
      <cMun>${dados.prestador.municipioIbge}</cMun>
      <serie>${dados.serie || '1'}</serie>
      <nro>${dados.numeroNota || '1'}</nro>
      <dhEmi>${new Date().toISOString()}</dhEmi>
      <compet>${dados.competencia}</compet>
    </ide>
    <prest>
      <CNPJ>${dados.prestador.cnpj}</CNPJ>
      <xNome>${dados.prestador.razaoSocial}</xNome>
      <Endereco>
        <xLgr>${dados.prestador.logradouro}</xLgr>
        <nro>${dados.prestador.numero}</nro>
        <xBairro>${dados.prestador.bairro}</xBairro>
        <cMun>${dados.prestador.municipioIbge}</cMun>
        <UF>${dados.prestador.uf}</UF>
        <CEP>${dados.prestador.cep}</CEP>
      </Endereco>
      <telefone>${dados.prestador.telefone || ''}</telefone>
      <email>${dados.prestador.email || ''}</email>
    </prest>
    ${tomadorXML}
    <serv>
      <cServ>${dados.servico.codigo || '1.19'}</cServ>
      <xServ>${dados.servico.descricao}</xServ>
      <cMun>${dados.prestador.municipioIbge}</cMun>
      <UF>${dados.prestador.uf}</UF>
    </serv>
    <valores>
      <vServ>${dados.servico.valor}</vServ>
      <vBC>${dados.servico.valor}</vBC>
      <vISS>${(Number(dados.servico.valor) * 0.03).toFixed(2)}</vISS>
    </valores>
  </infDPS>
</DPS>`;

  // Remove linhas com tags vazias
  xml = xml.replace(/<\w+><\/\w+>/g, '');
  return { xml, chaveAcesso };
}

// ========== ASSINATURA DIGITAL XMLDSig ==========

function assinarXML(xmlConteudo, certificadoPfx, senhaPfx) {
  try {
    // Ler certificado PFX
    const pfxDer = forge.util.createBuffer(certificadoPfx, 'base64').getBytes();
    const pfx = forge.pkcs12.pkcs12FromAsn1(forge.asn1.fromDer(pfxDer), senhaPfx);
    
    const bagChave = pfx.getBags({ bagType: forge.pki.oids.pkcs8ShroudedKeyBag })[forge.pki.oids.pkcs8ShroudedKeyBag] ||
                     pfx.getBags({ bagType: forge.pki.oids.keyBag })[forge.pki.oids.keyBag];
    const bagCert = pfx.getBags({ bagType: forge.pki.oids.certBag })[forge.pki.oids.certBag];

    if (!bagChave || !bagCert) throw new Error('Chave ou certificado não encontrados no arquivo PFX');
    
    const chavePrivadaPem = forge.pki.privateKeyToPem(bagChave[0].key);
    const certificadoPem = forge.pki.certificateToPem(bagCert[0].cert);

    // Extrai apenas <infDPS> para assinar
    const assinador = new SignedXml({
      canonicalizationAlgorithm: 'http://www.w3.org/2001/10/xml-exc-c14n#',
      signatureAlgorithm: 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256'
    });

    assinador.addReference(
      "//*[local-name(.)='infDPS']",
      ['http://www.w3.org/2000/09/xmldsig#enveloped-signature'],
      'http://www.w3.org/2001/04/xmlenc#sha256'
    );
    
    assinador.signingKey = chavePrivadaPem;
    assinador.cert = certificadoPem;
    assinador.computeSignature(xmlConteudo, {
      prefix: 'ds',
      location: { reference: "//*[local-name(.)='infDPS']", action: 'append' }
    });

    return assinador.getSignedXml();
  } catch (erro) {
    throw new Error(`Falha na assinatura: ${erro.message}`);
  }
}

function compactarParaBase64(xmlAssinado) {
  return new Promise((resolve, reject) => {
    zlib.gzip(xmlAssinado, (erro, resultado) => {
      if (erro) return reject(erro);
      resolve(resultado.toString('base64'));
    });
  });
}

// ========== ROTAS DA API ==========

app.post('/api/emitir-nfse', async (req, res) => {
  const timeout = setTimeout(() => res.status(504).json({ erro: 'Tempo esgotado — tente novamente' }), TIMEOUT_MS);

  try {
    const { dadosDPS, certificadoPfxBase64, senhaPfx, ambiente } = req.body;

    // 1. Validação prévia
    const erros = validarCamposObrigatorios(dadosDPS);
    if (erros.length > 0) {
      clearTimeout(timeout);
      return res.status(400).json({ erro: 'Dados incompletos', detalhes: erros });
    }

    // 2. Gerar XML da DPS
    const { xml, chaveAcesso } = gerarXMLDPS(dadosDPS);

    // 3. Assinar com certificado A1
    const certificadoBinario = Buffer.from(certificadoPfxBase64, 'base64');
    const xmlAssinado = assinarXML(xml, certificadoBinario, senhaPfx);

    // 4. Compactar em GZIP → Base64
    const dpsXmlGZipB64 = await compactarParaBase64(xmlAssinado);

    // 5. Enviar para API Nacional com mTLS
    const apiUrl = ambiente === 'producao' ? API_NFSE_PRODUCAO : API_NFSE_HOMOLOGACAO;
    
    const pfxDer = Buffer.from(certificadoPfxBase64, 'base64');
    const pfx = forge.pkcs12.pkcs12FromAsn1(forge.asn1.fromDer(pfxDer), senhaPfx);
    const bagChave = pfx.getBags({ bagType: forge.pki.oids.pkcs8ShroudedKeyBag })[forge.pki.oids.pkcs8ShroudedKeyBag] ||
                     pfx.getBags({ bagType: forge.pki.oids.keyBag })[forge.pki.oids.keyBag];
    const bagCert = pfx.getBags({ bagType: forge.pki.oids.certBag })[forge.pki.oids.certBag];
    
    const agenteHttps = new https.Agent({
      key: forge.pki.privateKeyToPem(bagChave[0].key),
      cert: forge.pki.certificateToPem(bagCert[0].cert),
      rejectUnauthorized: true,
      minVersion: 'TLSv1.2'
    });

    const resposta = await axios.post(apiUrl, 
      { dpsXmlGZipB64 },
      { httpsAgent: agenteHttps, timeout: TIMEOUT_MS, headers: { 'Content-Type': 'application/json' } }
    );

    clearTimeout(timeout);
    return res.json({
      sucesso: true,
      chaveAcesso,
      dadosRetorno: resposta.data,
      mensagem: 'Nota enviada com sucesso à API Nacional'
    });

  } catch (erro) {
    clearTimeout(timeout);
    console.error('Erro emissão:', erro.response?.data || erro.message);
    return res.status(erro.response?.status || 500).json({
      erro: 'Falha na emissão',
      mensagem: erro.message,
      detalhes: erro.response?.data || null
    });
  }
});

app.get('/api/consultar-nfse/:chaveAcesso', async (req, res) => {
  try {
    const { chaveAcesso } = req.params;
    const { ambiente } = req.query;
    const apiUrl = (ambiente === 'producao' ? API_NFSE_PRODUCAO : API_NFSE_HOMOLOGACAO) + `/${chaveAcesso}`;
    
    const resposta = await axios.get(apiUrl, { timeout: TIMEOUT_MS });
    return res.json({ sucesso: true, dados: resposta.data });
  } catch (erro) {
    return res.status(erro.response?.status || 500).json({
      erro: 'Falha na consulta',
      mensagem: erro.response?.data || erro.message
    });
  }
});

app.get('/api/health', (req, res) => res.json({ status: 'online', timestamp: new Date().toISOString() }));

app.listen(PORT, () => console.log(`✅ Servidor rodando na porta ${PORT}`));
