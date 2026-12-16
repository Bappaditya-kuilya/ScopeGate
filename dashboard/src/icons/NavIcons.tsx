import Icon from './Icon'

type NavScreenId = 'home' | 'task' | 'approval' | 'policy' | 'upstream' | 'audit' | 'ops' | 'benchmark' | 'dry-run'

interface NavIconProps {
  screen: NavScreenId
  size?: number
  color?: string
  className?: string
}

const SCREEN_ICON: Record<NavScreenId, string> = {
  home: 'home',
  task: 'task',
  approval: 'approval',
  policy: 'policy',
  upstream: 'upstream',
  audit: 'audit',
  ops: 'ops',
  benchmark: 'benchmark',
  'dry-run': 'dry-run',
}

export default function NavIcon({ screen, size = 24, color, className }: NavIconProps) {
  return <Icon name={SCREEN_ICON[screen]} size={size} color={color} className={className} />
}
