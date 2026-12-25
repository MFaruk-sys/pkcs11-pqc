import { useEffect, useMemo, useState } from 'react'
import {
  Background,
  BaseEdge,
  Handle,
  Position,
  ReactFlow,
  ReactFlowProvider,
  getBezierPath,
  useReactFlow,
  type Edge,
  type EdgeProps,
  type Node,
  type NodeProps,
} from '@xyflow/react'
import { Cpu, Globe, KeyRound, Server, Shield } from 'lucide-react'
import '@xyflow/react/dist/style.css'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Badge } from '@/components/ui/badge'
import { TimeStamp } from '@/components/time-stamp'
import { useConsole } from '@/context/console-provider'
import { t } from '@/lib/i18n'
import { quietOps, reducedMotion } from '@/lib/kripta'
import { cn } from '@/lib/utils'
import { EmptyState } from '@/components/state-panel'

const icons = {
  client: Globe,
  api: Server,
  pkcs11: Cpu,
  softhsm: KeyRound,
  payshield: Shield,
}

function FlowNode({ data }: NodeProps) {
  const Icon = icons[data.kind as keyof typeof icons]
  const pulsed = Boolean(data.pulsed)
  return (
    <div
      className={cn(
        'min-w-32 rounded-xl border bg-card px-3 py-2 shadow-sm transition-shadow',
        pulsed && 'ring-2 ring-primary shadow-[0_0_24px_color-mix(in_oklch,var(--primary)_45%,transparent)]'
      )}
    >
      <Handle type='target' position={Position.Left} className='!bg-primary' />
      <div className='flex items-center gap-2'>
        <span className='rounded-md bg-primary/10 p-1.5 text-primary'>
          <Icon className='size-4' />
        </span>
        <div>
          <div className='text-sm font-semibold'>{String(data.label)}</div>
          <div className='text-[11px] text-muted-foreground'>{String(data.hint)}</div>
        </div>
      </div>
      <Handle type='source' position={Position.Right} className='!bg-primary' />
    </div>
  )
}

function PacketEdge({
  id,
  sourceX,
  sourceY,
  targetX,
  targetY,
  sourcePosition,
  targetPosition,
  data,
}: EdgeProps) {
  const [path] = getBezierPath({ sourceX, sourceY, targetX, targetY, sourcePosition, targetPosition })
  const family = String(data?.family || 'system')
  const color = family === 'pqc' ? '#2dd4bf' : family === 'payment' ? '#c084fc' : family === 'classic' ? '#fbbf24' : '#94a3b8'
  const moving = Boolean(data?.moving) && !reducedMotion()
  return (
    <>
      <BaseEdge id={id} path={path} style={{ stroke: color, strokeWidth: moving ? 2.5 : 1.5, opacity: moving ? 1 : 0.45 }} />
      {moving ? (
        <circle r='6' fill={color} style={{ filter: family === 'pqc' ? 'drop-shadow(0 0 6px #2dd4bf)' : undefined }}>
          <animateMotion dur='0.85s' repeatCount='1' path={path} rotate='auto' />
        </circle>
      ) : null}
    </>
  )
}

function FitGraph({ stamp }: { stamp: string }) {
  const { fitView } = useReactFlow()
  useEffect(() => {
    const root = document.querySelector('[data-flow-root]')
    if (!root) return
    const fit = () => {
      void fitView({ padding: 0.22, duration: 0, minZoom: 0.2, maxZoom: 1.2 })
    }
    fit()
    const observer = new ResizeObserver(fit)
    observer.observe(root)
    window.addEventListener('resize', fit)
    return () => {
      observer.disconnect()
      window.removeEventListener('resize', fit)
    }
  }, [fitView, stamp])
  return null
}

const nodeTypes = { flow: FlowNode }
const edgeTypes = { packet: PacketEdge }

function FlowCanvas({
  nodes,
  edges,
}: {
  nodes: Node[]
  edges: Edge[]
}) {
  return (
    <ReactFlowProvider>
      <ReactFlow
        nodes={nodes}
        edges={edges}
        nodeTypes={nodeTypes}
        edgeTypes={edgeTypes}
        fitView
        fitViewOptions={{ padding: 0.22, minZoom: 0.2, maxZoom: 1.2 }}
        minZoom={0.2}
        maxZoom={1.2}
        panOnDrag={false}
        zoomOnScroll={false}
        nodesDraggable={false}
        nodesConnectable={false}
        elementsSelectable={false}
        proOptions={{ hideAttribution: true }}
      >
        <Background gap={18} size={1} />
        <FitGraph stamp={nodes.map((node) => node.id).join(',')} />
      </ReactFlow>
    </ReactFlowProvider>
  )
}

export function RequestFlowPanel({ compact = false }: { compact?: boolean }) {
  const { lang, pulses, active, feed } = useConsole()
  const [hop, setHop] = useState(0)
  const [, setTick] = useState(0)

  useEffect(() => {
    const id = window.setInterval(() => setTick((n) => n + 1), 250)
    return () => window.clearInterval(id)
  }, [])

  useEffect(() => {
    if (!active || active.phase !== 'start') {
      setHop(0)
      return
    }
    if (reducedMotion()) {
      setHop(3)
      return
    }
    setHop(1)
    const a = window.setTimeout(() => setHop(2), 450)
    const b = window.setTimeout(() => setHop(3), 900)
    return () => {
      window.clearTimeout(a)
      window.clearTimeout(b)
    }
  }, [active])

  const nodes: Node[] = useMemo(
    () => [
      { id: 'client', type: 'flow', position: { x: 0, y: 48 }, data: { kind: 'client', label: 'Client', hint: 'console / curl', pulsed: Boolean(pulses.client && Date.now() - pulses.client < 700) } },
      { id: 'api', type: 'flow', position: { x: 180, y: 48 }, data: { kind: 'api', label: 'REST API', hint: '/v1', pulsed: Boolean(pulses.api && Date.now() - pulses.api < 700) } },
      { id: 'pkcs11', type: 'flow', position: { x: 360, y: 48 }, data: { kind: 'pkcs11', label: 'Kripta.Pkcs11', hint: 'PKCS#11 3.2', pulsed: Boolean(pulses.pkcs11 && Date.now() - pulses.pkcs11 < 700) } },
      { id: 'softhsm', type: 'flow', position: { x: 560, y: 16 }, data: { kind: 'softhsm', label: 'SoftHSM', hint: 'token', pulsed: Boolean(pulses.softhsm && Date.now() - pulses.softhsm < 700) } },
      { id: 'payshield', type: 'flow', position: { x: 360, y: 140 }, data: { kind: 'payshield', label: 'PayShieldSim', hint: 'TEST/DEMO', pulsed: Boolean(pulses.payshield && Date.now() - pulses.payshield < 700) } },
    ],
    [pulses]
  )

  const family = active?.family || 'system'
  const payment = family === 'payment'
  const edges: Edge[] = [
    { id: 'e1', source: 'client', target: 'api', type: 'packet', data: { family, moving: hop === 1 } },
    { id: 'e2', source: 'api', target: 'pkcs11', type: 'packet', data: { family, moving: !payment && hop === 2 } },
    { id: 'e3', source: 'pkcs11', target: 'softhsm', type: 'packet', data: { family, moving: !payment && hop === 3 } },
    { id: 'e4', source: 'api', target: 'payshield', type: 'packet', data: { family: 'payment', moving: payment && hop >= 2 } },
  ]

  const visible = feed.filter((item) => !quietOps.has(item.operation))

  return (
    <div className={cn('grid min-w-0 gap-4', compact ? 'lg:grid-cols-[minmax(0,1fr)_280px]' : 'xl:grid-cols-[minmax(0,1fr)_300px]')}>
      <Card className='min-w-0 overflow-hidden py-4'>
        <CardHeader className='px-4'>
          <CardTitle className='flex items-center gap-2'>
            <Server className='size-4 text-primary' />
            {t(lang, 'flowTitle')}
          </CardTitle>
          <CardDescription>{t(lang, 'flowHint')}</CardDescription>
        </CardHeader>
        <CardContent className='px-2'>
          <div className='h-[260px] w-full min-w-0 rounded-lg border bg-muted/20' data-flow-root>
            <FlowCanvas nodes={nodes} edges={edges} />
          </div>
        </CardContent>
      </Card>
      <Card className='min-w-0 py-4'>
        <CardHeader className='px-4'>
          <CardTitle className='text-base'>{t(lang, 'liveFeed')}</CardTitle>
        </CardHeader>
        <CardContent className='space-y-2 px-4'>
          {visible.length === 0 ? (
            <EmptyState title={t(lang, 'emptyFeed')} />
          ) : (
            visible.map((item) => (
              <div key={item.id + item.at} className='rounded-lg border px-3 py-2'>
                <div className='flex items-center justify-between gap-2'>
                  <span className='truncate text-sm font-medium'>{item.algorithm || item.operation}</span>
                  <Badge variant={item.result === 'ok' ? 'secondary' : 'destructive'}>{item.result || 'done'}</Badge>
                </div>
                <p className='text-xs text-muted-foreground'>
                  {item.operation}
                  {item.latencyMs != null ? ` · ${item.latencyMs.toFixed(1)} ms` : ''}
                </p>
                <TimeStamp value={item.at} lang={lang} />
              </div>
            ))
          )}
        </CardContent>
      </Card>
    </div>
  )
}
